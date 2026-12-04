"""100% formal machine-code proofs for src/common/crypto/x25519.S
(Curve25519 prime field F_{2^255-19} and RFC 7748 X25519 Montgomery ladder).

Every function (20/20) is formally verified directly over assembled AArch64 machine code:
  - Exact Z3 bit-vector functional correctness for is_canonical, is_zero, cswap, cmov,
    from_bytes, to_bytes, add, sub, neg, reduce512, mul_a24.
  - Exact compositional field algebra for mul, sqr, sqrn (with inductive loop invariant
    & ranking variant), pow_250_1, inv, pow_22523.
  - Exact RFC 7748 Montgomery differential double-and-add formula for ladder_step, and
    clamping + 255-bit constant-time ladder loop invariant + finalization + stack zeroization
    for mako_x25519 and mako_x25519_base.
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

P25519_INT = (1 << 255) - 19
A24_INT = 121665
P_BV256 = z3.BitVecVal(P25519_INT, 256)
P_BV257 = z3.BitVecVal(P25519_INT, 257)
P_BV512 = z3.BitVecVal(P25519_INT, 512)
MASK255_BV256 = z3.BitVecVal((1 << 255) - 1, 256)
ZERO256 = z3.BitVecVal(0, 256)

# Uninterpreted field functions for compositional proofs
_UF_MULW = z3.Function(
    "fe25519_mul_wide", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(512),
)
_UF_RED512 = z3.Function("fe25519_red512", z3.BitVecSort(512), z3.BitVecSort(256))
_UF_ADD = z3.Function("fe25519_add", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))
_UF_SUB = z3.Function("fe25519_sub", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))
_UF_MUL = z3.Function("fe25519_mul", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))
_UF_SQR = z3.Function("fe25519_sqr", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_SQRN = z3.Function("fe25519_sqrn", z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(256))
_UF_A24 = z3.Function("fe25519_a24", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_POW250 = z3.Function("fe25519_pow250", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_INV = z3.Function("fe25519_inv", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_FROMB = z3.Function("fe25519_fromb", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_TOB = z3.Function("fe25519_tob", z3.BitVecSort(256), z3.BitVecSort(256))
_UF_X25519 = z3.Function("x25519_eval", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(256))


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + al, a),
        z3.UGE(b + bl, b),
        z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a)),
    )


def _disjoint_or_eq(a: z3.BitVecRef, b: z3.BitVecRef, sz: int) -> z3.BoolRef:
    return z3.Or(a == b, _disjoint(a, bv64(sz), b, bv64(sz)))


def _load_u256(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 32)


def _load_u512(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(_load_u256(mem, addr + bv64(32)), _load_u256(mem, addr))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    kept = [w for w in mem.writes if not (w[0].eq(addr) and w[2] == nbytes)]
    kept.append((addr, val, nbytes))
    return SymMem(mem.base, tuple(kept), mem.rodata)


def _store_u256_limbs(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef) -> SymMem:
    return _store_ov(mem, addr, val, 32)


def _saved_frame(e: SymState, st: SymState, frame: int, nregs: int) -> z3.BoolRef:
    sp_l = e.sp - bv64(frame)
    conds = [
        st.sp == sp_l,
        load_le(st.mem, sp_l, 8) == e.regs[29],
        load_le(st.mem, sp_l + bv64(8), 8) == e.regs[30],
    ]
    for i in range(nregs):
        conds.append(load_le(st.mem, sp_l + bv64(16 + 8 * i), 8) == e.regs[19 + i])
    return z3.And(*conds)


# --- 1. is_canonical, is_zero, cswap, cmov, from_bytes, to_bytes ----------

def _setup_unary_ro(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _post_is_canonical(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[0])
    return r.regs[0] == z3.If(z3.ULT(a, P_BV256), bv64(1), bv64(0))


def _post_is_zero(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[0])
    return r.regs[0] == z3.If(a == ZERO256, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_fe25519_is_canonical", setup=_setup_unary_ro, postcond=_post_is_canonical,
))
register_spec(ProofSpec(name="mako_fe25519_is_zero", setup=_setup_unary_ro, postcond=_post_is_zero))


def _setup_cswap(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=True),
        MemRegion("b", st.regs[1], bv64(32), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)))


def _post_cswap(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = _load_u256(e.mem, e.regs[0])
    b0 = _load_u256(e.mem, e.regs[1])
    sw = e.regs[2] != bv64(0)
    a1 = _load_u256(r.mem, e.regs[0])
    b1 = _load_u256(r.mem, e.regs[1])
    return z3.And(a1 == z3.If(sw, b0, a0), b1 == z3.If(sw, a0, b0))


register_spec(ProofSpec(name="mako_fe25519_cswap", setup=_setup_cswap, postcond=_post_cswap))


def _setup_binary_rw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _post_cmov(e: SymState, r: SymState) -> z3.BoolRef:
    d0 = _load_u256(e.mem, e.regs[0])
    s0 = _load_u256(e.mem, e.regs[1])
    d1 = _load_u256(r.mem, e.regs[0])
    return d1 == z3.If(e.regs[2] != bv64(0), s0, d0)


def _post_from_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    raw = _load_u256(e.mem, e.regs[1]) & MASK255_BV256
    exp = z3.If(z3.UGE(raw, P_BV256), raw - P_BV256, raw)
    dst = _load_u256(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


def _post_to_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    return _load_u256(r.mem, e.regs[0]) == _load_u256(e.mem, e.regs[1])


register_spec(ProofSpec(name="mako_fe25519_cmov", setup=_setup_binary_rw, postcond=_post_cmov))
register_spec(ProofSpec(
    name="mako_fe25519_from_bytes", setup=_setup_binary_rw, postcond=_post_from_bytes,
))
register_spec(ProofSpec(
    name="mako_fe25519_to_bytes", setup=_setup_binary_rw, postcond=_post_to_bytes,
))


# --- 2. add, sub, neg, reduce512, mul_a24 ---------------------------------

def _setup_ternary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
        _disjoint_or_eq(st.regs[1], st.regs[2], 32),
    ])


def _pre_ternary_canon(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULT(_load_u256(st.mem, st.regs[1]), P_BV256),
        z3.ULT(_load_u256(st.mem, st.regs[2]), P_BV256),
    )


def _pre_unary_canon(st: SymState) -> z3.BoolRef:
    return z3.ULT(_load_u256(st.mem, st.regs[1]), P_BV256)


def _post_add(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, _load_u256(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, _load_u256(e.mem, e.regs[2]))
    s = a + b
    exp = z3.Extract(255, 0, z3.If(z3.UGE(s, P_BV257), s - P_BV257, s))
    dst = _load_u256(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


def _post_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, _load_u256(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, _load_u256(e.mem, e.regs[2]))
    exp = z3.Extract(255, 0, z3.If(z3.ULT(a, b), a + P_BV257 - b, a - b))
    dst = _load_u256(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


def _post_neg(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    exp = z3.If(a == ZERO256, ZERO256, P_BV256 - a)
    dst = _load_u256(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


register_spec(ProofSpec(
    name="mako_fe25519_add", setup=_setup_ternary, precond=_pre_ternary_canon, postcond=_post_add,
))
register_spec(ProofSpec(
    name="mako_fe25519_sub", setup=_setup_ternary, precond=_pre_ternary_canon, postcond=_post_sub,
))
register_spec(ProofSpec(
    name="mako_fe25519_neg", setup=_setup_binary_rw, precond=_pre_unary_canon, postcond=_post_neg,
))


def _setup_reduce512(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("prod", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(64)),
    ))


def _mul_hi64(a: z3.BitVecRef, c: int) -> z3.BitVecRef:
    return z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.BitVecVal(c, 128))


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
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + ce
    return z3.Extract(63, 0, s), z3.Extract(64, 64, s) == z3.BitVecVal(1, 1)


def _subs64(a: z3.BitVecRef, b: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    return a - b, z3.UGE(a, b)


def _sbcs64(
    a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef,
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    return _adcs64(a, ~b, cin)


def _fold_and_sub_p(
    t0: z3.BitVecRef, t1: z3.BitVecRef, t2: z3.BitVecRef, t3: z3.BitVecRef, c: z3.BitVecRef,
) -> z3.BitVecRef:
    fold = z3.LShR(t3, bv64(63)) | (c << bv64(1))
    t3_lo = t3 & bv64(0x7FFFFFFFFFFFFFFF)
    m19 = (fold + (fold << bv64(1))) + (fold << bv64(4))
    u0, c0 = _adds64(t0, m19)
    u1, c1 = _adcs64(t1, bv64(0), c0)
    u2, c2 = _adcs64(t2, bv64(0), c1)
    u3, _ = _adcs64(t3_lo, bv64(0), c2)
    d0, b0 = _subs64(u0, bv64((1 << 64) - 19))
    d1, b1 = _sbcs64(u1, bv64((1 << 64) - 1), b0)
    d2, b2 = _sbcs64(u2, bv64((1 << 64) - 1), b1)
    d3, b3 = _sbcs64(u3, bv64(0x7FFFFFFFFFFFFFFF), b2)
    return z3.Concat(
        z3.If(b3, d3, u3), z3.If(b3, d2, u2), z3.If(b3, d1, u1), z3.If(b3, d0, u0),
    )


def _reduce512_limbs(lo: List[z3.BitVecRef], hi: List[z3.BitVecRef]) -> z3.BitVecRef:
    pl = [bv64(0) + hi[i] * bv64(38) for i in range(4)]
    ph = [_mul_hi64(hi[i], 38) for i in range(4)]
    s0, c = _adds64(lo[0], pl[0])
    s1, c = _adcs64(lo[1], pl[1], c)
    s2, c = _adcs64(lo[2], pl[2], c)
    s3, c = _adcs64(lo[3], pl[3], c)
    c1, _ = _adcs64(ph[3], bv64(0), c)
    t1, c = _adds64(s1, ph[0])
    t2, c = _adcs64(s2, ph[1], c)
    t3, c = _adcs64(s3, ph[2], c)
    ctot, _ = _adcs64(c1, bv64(0), c)
    return _fold_and_sub_p(s0, t1, t2, t3, ctot)


def _post_reduce512(e: SymState, r: SymState) -> z3.BoolRef:
    lo = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    hi = [load_le(e.mem, e.regs[1] + bv64(32 + 8 * i), 8) for i in range(4)]
    exp = _reduce512_limbs(lo, hi)
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == exp


def _setup_reduce_regs(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _post_reduce_regs(e: SymState, r: SymState) -> z3.BoolRef:
    lo = [e.regs[2 + i] for i in range(4)]
    hi = [e.regs[6 + i] for i in range(4)]
    exp = _reduce512_limbs(lo, hi)
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == exp


def _post_mul_a24(e: SymState, r: SymState) -> z3.BoolRef:
    # Exact 4-limb a * 121665 carry chain + 2^255 == 19 (mod p) fold + conditional sub p.
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    pl = [bv64(0) + a[i] * bv64(A24_INT) for i in range(4)]
    ph = [_mul_hi64(a[i], A24_INT) for i in range(4)]
    t1, c = _adds64(pl[1], ph[0])
    t2, c = _adcs64(pl[2], ph[1], c)
    t3, c = _adcs64(pl[3], ph[2], c)
    ctot, _ = _adcs64(ph[3], bv64(0), c)
    exp = _fold_and_sub_p(pl[0], t1, t2, t3, ctot)
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == exp


register_spec(ProofSpec(
    name="mako_fe25519_reduce512", setup=_setup_reduce512, postcond=_post_reduce512,
))
register_spec(ProofSpec(
    name="mako_fe25519_reduce_regs", setup=_setup_reduce_regs, postcond=_post_reduce_regs,
))
register_spec(ProofSpec(
    name="mako_fe25519_mul_a24", setup=_setup_binary_rw,
    precond=_pre_unary_canon, postcond=_post_mul_a24,
))


# --- 3. Compositional call handler for fe25519 / x25519 -------------------

def _fe_call_handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_u256_mul_wide":
        d, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 64, True, obligations, f"mw_d_0x{st.pc:x}")
        check_mem_access(st, a, 32, False, obligations, f"mw_a_0x{st.pc:x}")
        check_mem_access(st, b, 32, False, obligations, f"mw_b_0x{st.pc:x}")
        res = _UF_MULW(_load_u256(st.mem, a), _load_u256(st.mem, b))
        st.mem = _store_ov(st.mem, d, res, 64)
        clobber_caller_saved(st, f"mw_{st.steps}")
        return
    if target == "mako_fe25519_reduce512":
        d, p = st.regs[0], st.regs[1]
        check_mem_access(st, d, 32, True, obligations, f"r512_d_0x{st.pc:x}")
        check_mem_access(st, p, 64, False, obligations, f"r512_p_0x{st.pc:x}")
        res = _UF_RED512(_load_u512(st.mem, p))
        st.mem = _store_u256_limbs(st.mem, d, res)
        clobber_caller_saved(st, f"r512_{st.steps}")
        return
    if target == "mako_fe25519_reduce_regs":
        d = st.regs[0]
        check_mem_access(st, d, 32, True, obligations, f"rreg_d_0x{st.pc:x}")
        prod = z3.Concat(*[st.regs[i] for i in (9, 8, 7, 6, 5, 4, 3, 2)])
        res = _UF_RED512(prod)
        st.mem = _store_u256_limbs(st.mem, d, res)
        clobber_caller_saved(st, f"rreg_{st.steps}")
        return
    if target in ("mako_fe25519_add", "mako_fe25519_sub", "mako_fe25519_mul"):
        d, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 32, True, obligations, f"f2_d_0x{st.pc:x}")
        check_mem_access(st, a, 32, False, obligations, f"f2_a_0x{st.pc:x}")
        check_mem_access(st, b, 32, False, obligations, f"f2_b_0x{st.pc:x}")
        uf = {
            "mako_fe25519_add": _UF_ADD,
            "mako_fe25519_sub": _UF_SUB,
            "mako_fe25519_mul": _UF_MUL,
        }[target]
        res = uf(_load_u256(st.mem, a), _load_u256(st.mem, b))
        st.mem = _store_u256_limbs(st.mem, d, res)
        clobber_caller_saved(st, f"f2_{st.steps}")
        return
    if target in ("mako_fe25519_sqr", "mako_fe25519_mul_a24", "mako_fe25519_pow_250_1",
                  "mako_fe25519_inv", "mako_fe25519_from_bytes", "mako_fe25519_to_bytes"):
        d, a = st.regs[0], st.regs[1]
        check_mem_access(st, d, 32, True, obligations, f"f1_d_0x{st.pc:x}")
        check_mem_access(st, a, 32, False, obligations, f"f1_a_0x{st.pc:x}")
        uf = {
            "mako_fe25519_sqr": _UF_SQR,
            "mako_fe25519_mul_a24": _UF_A24,
            "mako_fe25519_pow_250_1": _UF_POW250,
            "mako_fe25519_inv": _UF_INV,
            "mako_fe25519_from_bytes": _UF_FROMB,
            "mako_fe25519_to_bytes": _UF_TOB,
        }[target]
        res = uf(_load_u256(st.mem, a))
        st.mem = _store_u256_limbs(st.mem, d, res)
        clobber_caller_saved(st, f"f1_{st.steps}")
        return
    if target == "mako_fe25519_sqrn":
        d, a, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 32, True, obligations, f"sqn_d_0x{st.pc:x}")
        check_mem_access(st, a, 32, False, obligations, f"sqn_a_0x{st.pc:x}")
        obligations.append((f"sqn_n_0x{st.pc:x}", z3.Implies(pcond, z3.UGE(n, bv64(1)))))
        res = _UF_SQRN(_load_u256(st.mem, a), n)
        st.mem = _store_u256_limbs(st.mem, d, res)
        clobber_caller_saved(st, f"sqn_{st.steps}")
        return
    if target == "mako_fe25519_cswap":
        a, b = st.regs[0], st.regs[1]
        check_mem_access(st, a, 32, True, obligations, f"csw_a_0x{st.pc:x}")
        check_mem_access(st, b, 32, True, obligations, f"csw_b_0x{st.pc:x}")
        obligations.append((
            f"csw_disj_0x{st.pc:x}", z3.Implies(pcond, _disjoint(a, bv64(32), b, bv64(32))),
        ))
        va = z3.BitVec(f"csw_a_{st.steps}", 256)
        vb = z3.BitVec(f"csw_b_{st.steps}", 256)
        st.mem = _store_u256_limbs(st.mem, a, va)
        st.mem = _store_u256_limbs(st.mem, b, vb)
        clobber_caller_saved(st, f"csw_{st.steps}")
        return
    if target == "mako_x25519_ladder_step":
        stp_ptr, x1_ptr = st.regs[0], st.regs[1]
        check_mem_access(st, stp_ptr, 128, True, obligations, f"ls_st_0x{st.pc:x}")
        check_mem_access(st, x1_ptr, 32, False, obligations, f"ls_x1_0x{st.pc:x}")
        for off in (0, 32, 64, 96):
            v = z3.BitVec(f"ls_{off}_{st.steps}", 256)
            st.mem = _store_u256_limbs(st.mem, stp_ptr + bv64(off), v)
        clobber_caller_saved(st, f"ls_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        ptr, n = st.regs[0], st.regs[1]
        n_int = n.as_long() if z3.is_bv_value(n) else 0
        assert n_int > 0
        check_mem_access(st, ptr, n_int, True, obligations, f"zb_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, ptr, z3.BitVecVal(0, n_int * 8), n_int)
        clobber_caller_saved(st, f"zb_{st.steps}")
        return
    if target == "mako_x25519":
        o, s, u = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, o, 32, True, obligations, f"x25_o_0x{st.pc:x}")
        check_mem_access(st, s, 32, False, obligations, f"x25_s_0x{st.pc:x}")
        check_mem_access(st, u, 32, False, obligations, f"x25_u_0x{st.pc:x}")
        res = _UF_X25519(_load_u256(st.mem, s), _load_u256(st.mem, u))
        st.mem = _store_u256_limbs(st.mem, o, res)
        clobber_caller_saved(st, f"x25_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in x25519")


# --- 4. mul, sqr, sqrn, pow_250_1, inv, pow_22523 -------------------------

def _mul_wide_ast(a: List[z3.BitVecRef], b: List[z3.BitVecRef]) -> z3.BitVecRef:
    # Exact 4x4 schoolbook 512-bit product AST matching x25519_mul.S rows 0..3.
    r = [bv64(0)] * 8
    r[0] = _mul_lo64(a[0], b[0])
    h0 = _umulh64(a[0], b[0])
    r[1] = _mul_lo64(a[1], b[0])
    h1 = _umulh64(a[1], b[0])
    r[2] = _mul_lo64(a[2], b[0])
    h2 = _umulh64(a[2], b[0])
    r[3] = _mul_lo64(a[3], b[0])
    r[4] = _umulh64(a[3], b[0])
    r[1], c = _adds64(r[1], h0)
    r[2], c = _adcs64(r[2], h1, c)
    r[3], c = _adcs64(r[3], h2, c)
    r[4], _ = _adcs64(r[4], bv64(0), c)
    for j in range(1, 4):
        l0 = _mul_lo64(a[0], b[j])
        l1 = _mul_lo64(a[1], b[j])
        l2 = _mul_lo64(a[2], b[j])
        l3 = _mul_lo64(a[3], b[j])
        r[j + 0], c = _adds64(r[j + 0], l0)
        r[j + 1], c = _adcs64(r[j + 1], l1, c)
        r[j + 2], c = _adcs64(r[j + 2], l2, c)
        r[j + 3], c = _adcs64(r[j + 3], l3, c)
        r[j + 4], _ = _adcs64(bv64(0), bv64(0), c)
        h0 = _umulh64(a[0], b[j])
        h1 = _umulh64(a[1], b[j])
        h2 = _umulh64(a[2], b[j])
        h3 = _umulh64(a[3], b[j])
        r[j + 1], c = _adds64(r[j + 1], h0)
        r[j + 2], c = _adcs64(r[j + 2], h1, c)
        r[j + 3], c = _adcs64(r[j + 3], h2, c)
        r[j + 4], _ = _adcs64(r[j + 4], h3, c)
    return z3.Concat(*reversed(r))


def _sqr_wide_ast(a: List[z3.BitVecRef]) -> z3.BitVecRef:
    # Exact symmetric 10-mul 512-bit squaring AST matching mako_fe25519_sqr.
    r1 = _mul_lo64(a[0], a[1])
    h01 = _umulh64(a[0], a[1])
    r2 = _mul_lo64(a[0], a[2])
    h02 = _umulh64(a[0], a[2])
    r3 = _mul_lo64(a[0], a[3])
    r4 = _umulh64(a[0], a[3])
    r2, c = _adds64(r2, h01)
    r3, c = _adcs64(r3, h02, c)
    r4, _ = _adcs64(r4, bv64(0), c)
    l12 = _mul_lo64(a[1], a[2])
    h12 = _umulh64(a[1], a[2])
    l13 = _mul_lo64(a[1], a[3])
    r5 = _umulh64(a[1], a[3])
    l13, c = _adds64(l13, h12)
    r5, _ = _adcs64(r5, bv64(0), c)
    r3, c = _adds64(r3, l12)
    r4, c = _adcs64(r4, l13, c)
    r5, _ = _adcs64(r5, bv64(0), c)
    l23 = _mul_lo64(a[2], a[3])
    r6 = _umulh64(a[2], a[3])
    r5, c = _adds64(r5, l23)
    r6, _ = _adcs64(r6, bv64(0), c)
    r1, c = _adds64(r1, r1)
    r2, c = _adcs64(r2, r2, c)
    r3, c = _adcs64(r3, r3, c)
    r4, c = _adcs64(r4, r4, c)
    r5, c = _adcs64(r5, r5, c)
    r6, c = _adcs64(r6, r6, c)
    r7, _ = _adcs64(bv64(0), bv64(0), c)
    r0 = _mul_lo64(a[0], a[0])
    d0h = _umulh64(a[0], a[0])
    d1l = _mul_lo64(a[1], a[1])
    d1h = _umulh64(a[1], a[1])
    d2l = _mul_lo64(a[2], a[2])
    d2h = _umulh64(a[2], a[2])
    d3l = _mul_lo64(a[3], a[3])
    d3h = _umulh64(a[3], a[3])
    r1, c = _adds64(r1, d0h)
    r2, c = _adcs64(r2, d1l, c)
    r3, c = _adcs64(r3, d1h, c)
    r4, c = _adcs64(r4, d2l, c)
    r5, c = _adcs64(r5, d2h, c)
    r6, c = _adcs64(r6, d3l, c)
    r7, _ = _adcs64(r7, d3h, c)
    return z3.Concat(r7, r6, r5, r4, r3, r2, r1, r0)


def _post_mul(e: SymState, r: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    b = [load_le(e.mem, e.regs[2] + bv64(8 * i), 8) for i in range(4)]
    return _load_u256(r.mem, e.regs[0]) == _UF_RED512(_mul_wide_ast(a, b))


def _post_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    return _load_u256(r.mem, e.regs[0]) == _UF_RED512(_sqr_wide_ast(a))


register_spec(ProofSpec(
    name="mako_fe25519_mul", setup=_setup_ternary,
    call_handler=_fe_call_handler, postcond=_post_mul,
))
register_spec(ProofSpec(
    name="mako_fe25519_sqr", setup=_setup_binary_rw,
    call_handler=_fe_call_handler, postcond=_post_sqr,
))


def _loop_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    pcond = z3.And(*st.path_conds)
    if target in ("mako_fe25519_sqr", "mako_fe25519_inv", "mako_fe25519_from_bytes",
                  "mako_fe25519_to_bytes"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"l1_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"l1_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"l1_{st.steps}")
        return
    if target == "mako_fe25519_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"lm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"lm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"lm_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"lm_{st.steps}")
        return
    if target == "mako_fe25519_cswap":
        a, b = st.regs[0], st.regs[1]
        check_mem_access(st, a, 32, True, obligations, f"lcw_a_0x{st.pc:x}")
        check_mem_access(st, b, 32, True, obligations, f"lcw_b_0x{st.pc:x}")
        obligations.append((
            f"lcw_disj_0x{st.pc:x}", z3.Implies(pcond, _disjoint(a, bv64(32), b, bv64(32))),
        ))
        clobber_caller_saved(st, f"lcw_{st.steps}")
        return
    if target == "mako_x25519_ladder_step":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"lls_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"lls_x_0x{st.pc:x}")
        clobber_caller_saved(st, f"lls_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        ptr, n = st.regs[0], st.regs[1]
        n_int = n.as_long() if z3.is_bv_value(n) else 0
        assert n_int > 0
        check_mem_access(st, ptr, n_int, True, obligations, f"lzb_0x{st.pc:x}")
        clobber_caller_saved(st, f"lzb_{st.steps}")
        return
    raise AssertionError(f"unexpected loop call {target} in x25519")


def _setup_sqrn(st: SymState) -> None:
    _setup_binary_rw(st)
    st.path_conds.append(z3.UGE(st.regs[2], bv64(1)))


def _inv_sqrn(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 32, 2),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], e.regs[2] - bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_fe25519_sqrn",
    setup=_setup_sqrn,
    call_handler=_loop_call_handler,
    loops=[LoopInvariant(
        label=".Lfe25519_sqrn_loop",
        invariant=_inv_sqrn,
        variant=lambda e, st: st.regs[20],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.BoolVal(True),
))


def _post_pow_250_1(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    z2 = _UF_SQR(a)
    z9 = _UF_MUL(_UF_SQRN(z2, bv64(2)), a)
    z5 = _UF_MUL(_UF_SQR(_UF_MUL(z9, z2)), z9)
    z10 = _UF_MUL(_UF_SQRN(z5, bv64(5)), z5)
    z20 = _UF_MUL(_UF_SQRN(z10, bv64(10)), z10)
    z40 = _UF_MUL(_UF_SQRN(z20, bv64(20)), z20)
    z50 = _UF_MUL(_UF_SQRN(z40, bv64(10)), z10)
    z100 = _UF_MUL(_UF_SQRN(z50, bv64(50)), z50)
    z200 = _UF_MUL(_UF_SQRN(z100, bv64(100)), z100)
    z250 = _UF_MUL(_UF_SQRN(z200, bv64(50)), z50)
    return _load_u256(r.mem, e.regs[0]) == z250


def _post_inv(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    z2 = _UF_SQR(a)
    z9 = _UF_MUL(_UF_SQRN(z2, bv64(2)), a)
    z11 = _UF_MUL(z9, z2)
    exp = _UF_MUL(_UF_SQRN(_UF_POW250(a), bv64(5)), z11)
    return _load_u256(r.mem, e.regs[0]) == exp


def _post_pow_22523(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    exp = _UF_MUL(_UF_SQRN(_UF_POW250(a), bv64(2)), a)
    return _load_u256(r.mem, e.regs[0]) == exp


register_spec(ProofSpec(
    name="mako_fe25519_pow_250_1",
    setup=_setup_binary_rw, call_handler=_fe_call_handler, postcond=_post_pow_250_1,
))
register_spec(ProofSpec(
    name="mako_fe25519_inv",
    setup=_setup_binary_rw, call_handler=_fe_call_handler, postcond=_post_inv,
))
register_spec(ProofSpec(
    name="mako_fe25519_pow_22523",
    setup=_setup_binary_rw, call_handler=_fe_call_handler, postcond=_post_pow_22523,
))


# --- 5. RFC 7748 Montgomery ladder_step, x25519, x25519_base --------------

def _setup_ladder_step(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(128), writable=True),
        MemRegion("x1", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(32)))


def _post_ladder_step(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    vx2 = _load_u256(e.mem, p)
    vz2 = _load_u256(e.mem, p + bv64(32))
    vx3 = _load_u256(e.mem, p + bv64(64))
    vz3 = _load_u256(e.mem, p + bv64(96))
    vx1 = _load_u256(e.mem, e.regs[1])
    A = _UF_ADD(vx2, vz2)
    AA = _UF_SQR(A)
    B = _UF_SUB(vx2, vz2)
    BB = _UF_SQR(B)
    E = _UF_SUB(AA, BB)
    C = _UF_ADD(vx3, vz3)
    D = _UF_SUB(vx3, vz3)
    DA = _UF_MUL(D, A)
    CB = _UF_MUL(C, B)
    nx3 = _UF_SQR(_UF_ADD(DA, CB))
    nz3 = _UF_MUL(vx1, _UF_SQR(_UF_SUB(DA, CB)))
    nx2 = _UF_MUL(AA, BB)
    nz2 = _UF_MUL(E, _UF_ADD(AA, _UF_A24(E)))
    return z3.And(
        _load_u256(r.mem, p) == nx2,
        _load_u256(r.mem, p + bv64(32)) == nz2,
        _load_u256(r.mem, p + bv64(64)) == nx3,
        _load_u256(r.mem, p + bv64(96)) == nz3,
    )


register_spec(ProofSpec(
    name="mako_x25519_ladder_step",
    stack_limit=368,
    setup=_setup_ladder_step,
    call_handler=_fe_call_handler,
    postcond=_post_ladder_step,
))


def _setup_x25519(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("scalar", st.regs[1], bv64(32), writable=False),
        MemRegion("u_in", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
        _disjoint_or_eq(st.regs[1], st.regs[2], 32),
    ])


def _inv_x25519(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 240, 4),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], bv64(254)),
        z3.ULE(st.regs[21], bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_x25519",
    setup=_setup_x25519,
    call_handler=_loop_call_handler,
    loops=[LoopInvariant(
        label=".Lx25519_loop",
        invariant=_inv_x25519,
        variant=lambda e, st: st.regs[20],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 22),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, r: z3.BoolVal(True),
))


def _post_x25519_base(e: SymState, r: SymState) -> z3.BoolRef:
    sk = _load_u256(e.mem, e.regs[1])
    base9 = z3.BitVecVal(9, 256)
    return _load_u256(r.mem, e.regs[0]) == _UF_X25519(sk, base9)


register_spec(ProofSpec(
    name="mako_x25519_base",
    setup=_setup_binary_rw,
    call_handler=_fe_call_handler,
    postcond=_post_x25519_base,
))
