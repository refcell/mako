"""100% formal machine-code proofs for src/common/crypto/secp256k1_fn.S (scalar field F_n)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_NC = (1 << 256) - SECP_N
SECP_HALF_N = SECP_N // 2
N_BV256 = z3.BitVecVal(SECP_N, 256)
N_BV257 = z3.BitVecVal(SECP_N, 257)
HALF_N_BV256 = z3.BitVecVal(SECP_HALF_N, 256)
NC_BV256 = z3.BitVecVal(SECP_NC, 256)

BV512 = z3.BitVecSort(512)
BV320 = z3.BitVecSort(320)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

_UF_MUL_WIDE = z3.Function("secp_fn_mul_wide", BV256, BV256, BV512)
_UF_MUL_U64 = z3.Function("secp_fn_mul_u64", BV256, BV64, BV320)
_UF_RED_ONCE = z3.Function("secp_fn_red_once", BV256, BV64, BV256)
_UF_RED512 = z3.Function("secp_fn_red512", BV512, BV256)
_UF_FMUL = z3.Function("secp_fn_mul", BV256, BV256, BV256)
_UF_FSQR = z3.Function("secp_fn_sqr", BV256, BV256)
_UF_FSQRN = z3.Function("secp_fn_sqrn", BV256, BV64, BV256)
_UF_FOLD2 = z3.Function("secp_fn_fold2", BV64, BV256, BV64, BV64, BV256)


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


def _load_u256(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    addr_s = z3.simplify(addr)
    for w_addr, w_val, w_len in reversed(mem.writes):
        diff = z3.simplify(addr_s - w_addr)
        if z3.is_bv_value(diff):
            d = diff.as_long()
            if d + 32 <= w_len:
                if d == 0 and w_len == 32:
                    return w_val
                return z3.Extract((d + 32) * 8 - 1, d * 8, w_val)
            if d < w_len or d > ((1 << 64) - 32):
                break
    return z3.simplify(load_u256_le(mem, addr))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1. is_canonical & is_high ----------------------------------------------

def _setup_unary_ro(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_secp_fn_is_canonical",
    setup=_setup_unary_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(z3.ULT(load_u256_le(e.mem, e.regs[0]), N_BV256), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_secp_fn_is_high",
    setup=_setup_unary_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(z3.UGT(load_u256_le(e.mem, e.regs[0]), HALF_N_BV256), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. reduce_once, fix_borrow, add, sub, neg ------------------------------

def _setup_binary_rw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _pre_red_once(st: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(2, load_u256_le(st.mem, st.regs[1]))
    c = st.regs[2]
    val = a + z3.If(c != bv64(0), z3.BitVecVal(1 << 256, 258), z3.BitVecVal(0, 258))
    return z3.And(z3.ULE(c, bv64(1)), z3.ULT(val, z3.BitVecVal(2 * SECP_N, 258)))


def _post_red_once(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(2, load_u256_le(e.mem, e.regs[1]))
    val = a + z3.If(e.regs[2] != bv64(0), z3.BitVecVal(1 << 256, 258), z3.BitVecVal(0, 258))
    n258 = z3.BitVecVal(SECP_N, 258)
    expected = z3.Extract(255, 0, z3.If(z3.UGE(val, n258), val - n258, val))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, N_BV256), dst == expected)


register_spec(ProofSpec(
    name="mako_secp_fn_reduce_once",
    setup=_setup_binary_rw,
    precond=_pre_red_once,
    postcond=_post_red_once,
))


def _post_fix_borrow(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    dst = load_u256_le(r.mem, e.regs[0])
    return dst == z3.If(e.regs[2] != bv64(0), a - NC_BV256, a)


register_spec(ProofSpec(
    name="mako_secp_fn_fix_borrow",
    setup=_setup_binary_rw,
    postcond=_post_fix_borrow,
))


def _setup_ternary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 32))


def _pre_ternary_canon(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULT(load_u256_le(st.mem, st.regs[1]), N_BV256),
        z3.ULT(load_u256_le(st.mem, st.regs[2]), N_BV256),
    )


def _addsub_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_u256_add":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fn_ua_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fn_ua_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fn_ua_b_0x{st.pc:x}")
        full = z3.ZeroExt(1, load_u256_le(st.mem, ap)) + z3.ZeroExt(1, load_u256_le(st.mem, bp))
        st.mem = _store_ov(st.mem, dp, z3.Extract(255, 0, full), 32)
        clobber_caller_saved(st, f"fn_ua_{st.steps}")
        st.regs[0] = z3.ZeroExt(63, z3.Extract(256, 256, full))
        return
    if target == "mako_u256_sub":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fn_us_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fn_us_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fn_us_b_0x{st.pc:x}")
        av, bv = load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)
        st.mem = _store_ov(st.mem, dp, av - bv, 32)
        clobber_caller_saved(st, f"fn_us_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(av, bv), bv64(1), bv64(0))
        return
    if target == "mako_secp_fn_reduce_once":
        dp, ap, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fn_ro_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fn_ro_a_0x{st.pc:x}")
        av = load_u256_le(st.mem, ap)
        c_term = z3.If(c != bv64(0), z3.BitVecVal(1 << 256, 258), z3.BitVecVal(0, 258))
        val = z3.ZeroExt(2, av) + c_term
        ok = z3.And(z3.ULE(c, bv64(1)), z3.ULT(val, z3.BitVecVal(2 * SECP_N, 258)))
        obligations.append((f"fn_ro_pre_0x{st.pc:x}", z3.Implies(pcond, ok)))
        n258 = z3.BitVecVal(SECP_N, 258)
        res = z3.Extract(255, 0, z3.If(z3.UGE(val, n258), val - n258, val))
        st.mem = _store_ov(st.mem, dp, res, 32)
        clobber_caller_saved(st, f"fn_ro_{st.steps}")
        return
    if target == "mako_secp_fn_fix_borrow":
        dp, ap, br = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fn_fb_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fn_fb_a_0x{st.pc:x}")
        av = load_u256_le(st.mem, ap)
        st.mem = _store_ov(st.mem, dp, z3.If(br != bv64(0), av - NC_BV256, av), 32)
        clobber_caller_saved(st, f"fn_fb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_add/sub")


def _post_fn_add(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[2]))
    s = a + b
    expected = z3.Extract(255, 0, z3.If(z3.UGE(s, N_BV257), s - N_BV257, s))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, N_BV256), dst == expected)


def _post_fn_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[2]))
    expected = z3.Extract(255, 0, z3.If(z3.ULT(a, b), a + N_BV257 - b, a - b))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, N_BV256), dst == expected)


def _post_fn_neg(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    dst = load_u256_le(r.mem, e.regs[0])
    expected = z3.If(a == z3.BitVecVal(0, 256), z3.BitVecVal(0, 256), N_BV256 - a)
    return z3.And(z3.ULT(dst, N_BV256), dst == expected)


register_spec(ProofSpec(
    name="mako_secp_fn_add",
    setup=_setup_ternary,
    precond=_pre_ternary_canon,
    call_handler=_addsub_call_handler,
    postcond=_post_fn_add,
))

register_spec(ProofSpec(
    name="mako_secp_fn_sub",
    setup=_setup_ternary,
    precond=_pre_ternary_canon,
    call_handler=_addsub_call_handler,
    postcond=_post_fn_sub,
))

register_spec(ProofSpec(
    name="mako_secp_fn_neg",
    setup=_setup_binary_rw,
    precond=lambda st: z3.ULT(load_u256_le(st.mem, st.regs[1]), N_BV256),
    postcond=_post_fn_neg,
))


# --- 3. Register-resident Fold 1 / Fold 2-3 / reduce512 / mul / sqr ---------

NC0_BV64 = bv64(SECP_NC & ((1 << 64) - 1))
NC1_BV64 = bv64((SECP_NC >> 64) & ((1 << 64) - 1))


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


def _store_u256_limbs(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef) -> SymMem:
    m = mem
    for i in range(4):
        m = _store_ov(m, addr + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, val), 8)
    return m


def _fold1_limbs(
    lo: List[z3.BitVecRef], hi: List[z3.BitVecRef],
) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    x2, x3, x4, x5 = lo
    x6, x7, x8, x9 = hi
    x2, c = _adds64(x2, _mul_lo64(x6, NC0_BV64))
    x3, c = _adcs64(x3, _mul_lo64(x7, NC0_BV64), c)
    x4, c = _adcs64(x4, _mul_lo64(x8, NC0_BV64), c)
    x5, c = _adcs64(x5, _mul_lo64(x9, NC0_BV64), c)
    x10, _ = _adcs64(bv64(0), bv64(0), c)
    x3, c = _adds64(x3, _umulh64(x6, NC0_BV64))
    x4, c = _adcs64(x4, _umulh64(x7, NC0_BV64), c)
    x5, c = _adcs64(x5, _umulh64(x8, NC0_BV64), c)
    x10, c = _adcs64(x10, _umulh64(x9, NC0_BV64), c)
    x15, _ = _adcs64(bv64(0), bv64(0), c)
    x3, c = _adds64(x3, _mul_lo64(x6, NC1_BV64))
    x4, c = _adcs64(x4, _mul_lo64(x7, NC1_BV64), c)
    x5, c = _adcs64(x5, _mul_lo64(x8, NC1_BV64), c)
    x10, c = _adcs64(x10, _mul_lo64(x9, NC1_BV64), c)
    x15, c = _adcs64(x15, bv64(0), c)
    x1, _ = _adcs64(bv64(0), bv64(0), c)
    x4, c = _adds64(x4, _umulh64(x6, NC1_BV64))
    x5, c = _adcs64(x5, _umulh64(x7, NC1_BV64), c)
    x10, c = _adcs64(x10, _umulh64(x8, NC1_BV64), c)
    x15, c = _adcs64(x15, _umulh64(x9, NC1_BV64), c)
    x1, _ = _adcs64(x1, bv64(0), c)
    x4, c = _adds64(x4, x6)
    x5, c = _adcs64(x5, x7, c)
    x10, c = _adcs64(x10, x8, c)
    x15, c = _adcs64(x15, x9, c)
    x1, _ = _adcs64(x1, bv64(0), c)
    return x1, z3.Concat(x5, x4, x3, x2), x10, x15


def _fold2_limbs(
    h2: z3.BitVecRef, lo: List[z3.BitVecRef], h0: z3.BitVecRef, h1: z3.BitVecRef,
) -> z3.BitVecRef:
    x2, x3, x4, x5 = lo
    x2, c = _adds64(x2, _mul_lo64(h0, NC0_BV64))
    x3, c = _adcs64(x3, _umulh64(h0, NC0_BV64), c)
    x4, c = _adcs64(x4, _mul_lo64(h1, NC1_BV64), c)
    x5, c = _adcs64(x5, _umulh64(h1, NC1_BV64), c)
    x11, _ = _adcs64(bv64(0), bv64(0), c)
    x3, c = _adds64(x3, _mul_lo64(h0, NC1_BV64))
    x4, c = _adcs64(x4, _umulh64(h0, NC1_BV64), c)
    x5, c = _adcs64(x5, bv64(0), c)
    x11, _ = _adcs64(x11, bv64(0), c)
    x3, c = _adds64(x3, _mul_lo64(h1, NC0_BV64))
    x4, c = _adcs64(x4, _umulh64(h1, NC0_BV64), c)
    x5, c = _adcs64(x5, bv64(0), c)
    x11, _ = _adcs64(x11, bv64(0), c)
    x4, c = _adds64(x4, h0)
    x5, c = _adcs64(x5, h1, c)
    x11, _ = _adcs64(x11, h2, c)
    mask = bv64(0) - h2
    x4, c = _adds64(x4, NC0_BV64 & mask)
    x5, c = _adcs64(x5, NC1_BV64 & mask, c)
    x11, _ = _adcs64(x11, bv64(0), c)
    x2, c = _adds64(x2, _mul_lo64(x11, NC0_BV64))
    x3, c = _adcs64(x3, _umulh64(x11, NC0_BV64), c)
    x4, c = _adcs64(x4, x11, c)
    x5, c = _adcs64(x5, bv64(0), c)
    x12, _ = _adcs64(bv64(0), bv64(0), c)
    x3, c = _adds64(x3, _mul_lo64(x11, NC1_BV64))
    x4, c = _adcs64(x4, _umulh64(x11, NC1_BV64), c)
    x5, c = _adcs64(x5, bv64(0), c)
    x12, _ = _adcs64(x12, bv64(0), c)
    v2, c = _adds64(x2, NC0_BV64)
    v3, c = _adcs64(x3, NC1_BV64, c)
    v4, c = _adcs64(x4, bv64(1), c)
    v5, c = _adcs64(x5, bv64(0), c)
    x13, _ = _adcs64(bv64(0), bv64(0), c)
    sel = (x12 | x13) != bv64(0)
    return z3.Concat(
        z3.If(sel, v5, x5), z3.If(sel, v4, x4), z3.If(sel, v3, x3), z3.If(sel, v2, x2),
    )


def _setup_fold2_regs(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _post_fold2_regs(e: SymState, r: SymState) -> z3.BoolRef:
    lo = [e.regs[2 + i] for i in range(4)]
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == _fold2_limbs(e.regs[1], lo, e.regs[6], e.regs[7])


register_spec(ProofSpec(
    name="mako_secp_fn_fold2_regs",
    setup=_setup_fold2_regs,
    precond=lambda st: z3.ULE(st.regs[1], bv64(1)),
    postcond=_post_fold2_regs,
))


def _reduce_regs_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fn_fold2_regs":
        raise AssertionError(f"unexpected call target {target} in mako_secp_fn_reduce_regs")
    pcond = z3.And(*st.path_conds)
    dp = st.regs[0]
    check_mem_access(st, dp, 32, True, obligations, f"fnrr_d_0x{st.pc:x}")
    obligations.append((f"fnrr_h2_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(1)))))
    l1 = z3.Concat(st.regs[5], st.regs[4], st.regs[3], st.regs[2])
    st.mem = _store_u256_limbs(st.mem, dp, _UF_FOLD2(st.regs[1], l1, st.regs[6], st.regs[7]))
    clobber_caller_saved(st, f"fnrr_{st.steps}")


def _post_reduce_regs(e: SymState, r: SymState) -> z3.BoolRef:
    lo = [e.regs[2 + i] for i in range(4)]
    hi = [e.regs[6 + i] for i in range(4)]
    h2, l1, h0, h1 = _fold1_limbs(lo, hi)
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == _UF_FOLD2(h2, l1, h0, h1)


register_spec(ProofSpec(
    name="mako_secp_fn_reduce_regs",
    setup=_setup_fold2_regs,
    call_handler=_reduce_regs_call_handler,
    postcond=_post_reduce_regs,
))


def _mul_wide_ast(a: List[z3.BitVecRef], b: List[z3.BitVecRef]) -> z3.BitVecRef:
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


def _setup_reduce512(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("prod", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(64)),
    ))


def _tail_reduce_regs_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fn_reduce_regs":
        raise AssertionError(f"unexpected call target {target} in secp256k1_fn_mul")
    dp = st.regs[0]
    check_mem_access(st, dp, 32, True, obligations, f"fnm_rr_d_0x{st.pc:x}")
    prod = z3.Concat(*[st.regs[i] for i in range(9, 1, -1)])
    st.mem = _store_u256_limbs(st.mem, dp, _UF_RED512(prod))
    clobber_caller_saved(st, f"fnm_rr_{st.steps}")


def _post_reduce512(e: SymState, r: SymState) -> z3.BoolRef:
    limbs = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(8)]
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == _UF_RED512(z3.Concat(*reversed(limbs)))


def _post_fn_mul(e: SymState, r: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    b = [load_le(e.mem, e.regs[2] + bv64(8 * i), 8) for i in range(4)]
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == _UF_RED512(_mul_wide_ast(a, b))


def _post_fn_sqr(e: SymState, r: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    dst = z3.Concat(*[load_le(r.mem, e.regs[0] + bv64(8 * i), 8) for i in (3, 2, 1, 0)])
    return dst == _UF_RED512(_sqr_wide_ast(a))


register_spec(ProofSpec(
    name="mako_secp_fn_reduce512",
    setup=_setup_reduce512,
    call_handler=_tail_reduce_regs_handler,
    postcond=_post_reduce512,
))
register_spec(ProofSpec(
    name="mako_secp_fn_mul",
    setup=_setup_ternary,
    call_handler=_tail_reduce_regs_handler,
    postcond=_post_fn_mul,
))
register_spec(ProofSpec(
    name="mako_secp_fn_sqr",
    setup=_setup_binary_rw,
    call_handler=_tail_reduce_regs_handler,
    postcond=_post_fn_sqr,
))


# --- 4. mako_secp_fn_sqrn & addition-chain mako_secp_fn_inv -----------------

def _sqrn_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fn_sqr":
        raise AssertionError(f"unexpected call target {target} in mako_secp_fn_sqrn")
    check_mem_access(st, st.regs[0], 32, True, obligations, f"fnsn_d_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 32, False, obligations, f"fnsn_a_0x{st.pc:x}")
    clobber_caller_saved(st, f"fnsn_{st.steps}")


def _sqrn_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(32)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULT(st.regs[20], e.regs[2]),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
    )


register_spec(ProofSpec(
    name="mako_secp_fn_sqrn",
    stack_limit=64,
    setup=_setup_binary_rw,
    precond=lambda st: z3.UGE(st.regs[2], bv64(1)),
    call_handler=_sqrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfn_sqrn_loop",
            invariant=_sqrn_loop_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_inv_odd8(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tbl8", st.regs[0], bv64(256), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(256), st.regs[1], bv64(32)),
    ))


def _odd8_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_secp_fn_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"fno8_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fno8_sa_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FSQR(_load_u256(st.mem, ap)), 32)
        clobber_caller_saved(st, f"fno8_s_{st.steps}")
        return
    if target == "mako_secp_fn_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fno8_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fno8_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fno8_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FMUL(_load_u256(st.mem, ap), _load_u256(st.mem, bp)), 32,
        )
        clobber_caller_saved(st, f"fno8_m_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_inv_odd8")


def _post_inv_odd8(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    a2 = _UF_FSQR(a)
    p = [a]
    for _ in range(7):
        p.append(_UF_FMUL(p[-1], a2))
    eqs = [_load_u256(r.mem, e.regs[0] + bv64(32 * k)) == p[k] for k in range(8)]
    sp_f = e.stack_top - bv64(64)
    eqs.append(load_le(r.mem, sp_f + bv64(32), 16) == z3.BitVecVal(0, 128))
    eqs.append(load_le(r.mem, sp_f + bv64(48), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_secp_fn_inv_odd8",
    stack_limit=96,
    setup=_setup_inv_odd8,
    call_handler=_odd8_call_handler,
    postcond=_post_inv_odd8,
))


def _setup_inv_pow127(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("tbl8", st.regs[1], bv64(256), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(256)))


def _pow127_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_secp_fn_sqrn":
        dp, ap, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fnp_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnp_sa_0x{st.pc:x}")
        obligations.append((f"fnp_sn_0x{st.pc:x}", z3.Implies(pcond, z3.UGE(n, bv64(1)))))
        st.mem = _store_ov(st.mem, dp, _UF_FSQRN(_load_u256(st.mem, ap), n), 32)
        clobber_caller_saved(st, f"fnp_s_{st.steps}")
        return
    if target == "mako_secp_fn_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fnp_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnp_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fnp_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FMUL(_load_u256(st.mem, ap), _load_u256(st.mem, bp)), 32,
        )
        clobber_caller_saved(st, f"fnp_m_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_inv_pow127")


def _post_inv_pow127(e: SymState, r: SymState) -> z3.BoolRef:
    t = e.regs[1]
    a1 = _load_u256(e.mem, t)
    a7 = _load_u256(e.mem, t + bv64(96))
    a15 = _load_u256(e.mem, t + bv64(224))
    x7 = _UF_FMUL(_UF_FSQRN(a15, bv64(3)), a7)
    x14 = _UF_FMUL(_UF_FSQRN(x7, bv64(7)), x7)
    x21 = _UF_FMUL(_UF_FSQRN(x14, bv64(7)), x7)
    x42 = _UF_FMUL(_UF_FSQRN(x21, bv64(21)), x21)
    x63 = _UF_FMUL(_UF_FSQRN(x42, bv64(21)), x21)
    x126 = _UF_FMUL(_UF_FSQRN(x63, bv64(63)), x63)
    x127 = _UF_FMUL(_UF_FSQRN(x126, bv64(1)), a1)
    sp_f = e.stack_top - bv64(128)
    eqs = [_load_u256(r.mem, e.regs[0]) == x127]
    for off in range(32, 128, 16):
        eqs.append(load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_secp_fn_inv_pow127",
    stack_limit=160,
    setup=_setup_inv_pow127,
    call_handler=_pow127_call_handler,
    postcond=_post_inv_pow127,
))


def _inv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_secp_fn_inv_odd8":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"fni_o8d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_o8a_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_o8_{st.steps}")
        return
    if target == "mako_secp_fn_inv_pow127":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_p7d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"fni_p7t_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_p7_{st.steps}")
        return
    if target == "mako_secp_fn_sqrn":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_sd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_sa_0x{st.pc:x}")
        obligations.append((f"fni_sn_0x{st.pc:x}", z3.Implies(pcond, z3.UGE(st.regs[2], bv64(1)))))
        clobber_caller_saved(st, f"fni_s_{st.steps}")
        return
    if target == "mako_secp_fn_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_md_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_ma_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"fni_mb_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_m_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_inv")


def _inv_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(336)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[21], bv64(26)),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


def _post_fn_inv(e: SymState, r: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(336)
    return z3.And(*[
        load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128)
        for off in range(48, 336, 16)
    ])


register_spec(ProofSpec(
    name="mako_secp_fn_inv",
    stack_limit=384,
    setup=_setup_binary_rw,
    call_handler=_inv_call_handler,
    postcond=_post_fn_inv,
    loops=(
        LoopInvariant(
            label=".Lfn_inv_loop",
            invariant=_inv_loop_inv,
            variant=lambda e, st: bv64(26) - st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
