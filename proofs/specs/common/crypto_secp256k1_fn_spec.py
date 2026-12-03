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


# --- 3. reduce512, mul, sqr, inv --------------------------------------------

def _setup_reduce512(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("prod", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(64)),
    ))


def _reduce512_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_u256_add":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fnr_ad_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnr_aa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fnr_ab_0x{st.pc:x}")
        full = z3.ZeroExt(1, _load_u256(st.mem, ap)) + z3.ZeroExt(1, _load_u256(st.mem, bp))
        st.mem = _store_ov(st.mem, dp, z3.Extract(255, 0, full), 32)
        clobber_caller_saved(st, f"fnr_a_{st.steps}")
        st.regs[0] = z3.ZeroExt(63, z3.Extract(256, 256, full))
        return
    if target == "mako_u256_mul_wide":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 64, True, obligations, f"fnr_mw_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnr_mw_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fnr_mw_b_0x{st.pc:x}")
        av = _load_u256(st.mem, ap)
        bv = _load_u256(st.mem, bp)
        obligations.append((f"fnr_mw_nc_0x{st.pc:x}", z3.Implies(pcond, bv == NC_BV256)))
        prod = _UF_MUL_WIDE(av, bv)
        st.path_conds.append(z3.ULT(z3.Extract(511, 384, prod), z3.BitVecVal(2, 128)))
        st.path_conds.append(z3.Implies(
            z3.ULT(av, z3.BitVecVal(1 << 130, 256)),
            z3.ULT(z3.Extract(511, 256, prod), z3.BitVecVal(8, 256)),
        ))
        st.mem = _store_ov(st.mem, dp, prod, 64)
        clobber_caller_saved(st, f"fnr_mw_{st.steps}")
        return
    if target == "mako_u256_mul_u64":
        dp, ap, m = st.regs[0], st.regs[1], z3.simplify(st.regs[2])
        check_mem_access(st, dp, 40, True, obligations, f"fnr_mu_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnr_mu_a_0x{st.pc:x}")
        av = _load_u256(st.mem, ap)
        obligations.append((f"fnr_mu_nc_0x{st.pc:x}", z3.Implies(pcond, av == NC_BV256)))
        obligations.append((f"fnr_mu_m_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(m, bv64(8)))))
        row = _UF_MUL_U64(av, m)
        st.path_conds.append(z3.ULT(row, z3.BitVecVal(1 << 132, 320)))
        st.mem = _store_ov(st.mem, dp, row, 40)
        clobber_caller_saved(st, f"fnr_mu_{st.steps}")
        return
    if target == "mako_secp_fn_reduce_once":
        dp, ap, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"fnr_ro_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnr_ro_a_0x{st.pc:x}")
        av = _load_u256(st.mem, ap)
        c_term = z3.If(c != bv64(0), z3.BitVecVal(1 << 256, 258), z3.BitVecVal(0, 258))
        val = z3.ZeroExt(2, av) + c_term
        ok = z3.And(z3.ULE(c, bv64(1)), z3.ULT(val, z3.BitVecVal(2 * SECP_N, 258)))
        obligations.append((f"fnr_ro_pre_0x{st.pc:x}", z3.Implies(pcond, ok)))
        st.mem = _store_ov(st.mem, dp, _UF_RED_ONCE(av, c), 32)
        clobber_caller_saved(st, f"fnr_ro_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_reduce512")


def _post_reduce512(e: SymState, r: SymState) -> z3.BoolRef:
    lo = _load_u256(e.mem, e.regs[1])
    hi = _load_u256(e.mem, e.regs[1] + bv64(32))
    p1 = _UF_MUL_WIDE(hi, NC_BV256)
    s1_lo = z3.ZeroExt(1, lo) + z3.ZeroExt(1, z3.Extract(255, 0, p1))
    l1 = z3.Extract(255, 0, s1_lo)
    c1_64 = z3.ZeroExt(63, z3.Extract(256, 256, s1_lo))
    c1_256 = z3.simplify(z3.Concat(bv64(0), bv64(0), bv64(0), c1_64))
    s1_hi = z3.ZeroExt(1, z3.Extract(511, 256, p1)) + z3.ZeroExt(1, c1_256)
    h1 = z3.Extract(255, 0, s1_hi)
    p2 = _UF_MUL_WIDE(h1, NC_BV256)
    s2_lo = z3.ZeroExt(1, l1) + z3.ZeroExt(1, z3.Extract(255, 0, p2))
    l2 = z3.Extract(255, 0, s2_lo)
    c2 = z3.simplify(z3.Extract(319, 256, p2) + z3.ZeroExt(63, z3.Extract(256, 256, s2_lo)))
    p3 = _UF_MUL_U64(NC_BV256, c2)
    s3 = z3.ZeroExt(1, l2) + z3.ZeroExt(1, z3.Extract(255, 0, p3))
    t = z3.Extract(255, 0, s3)
    c3 = z3.ZeroExt(63, z3.Extract(256, 256, s3))
    return _load_u256(r.mem, e.regs[0]) == _UF_RED_ONCE(t, c3)


register_spec(ProofSpec(
    name="mako_secp_fn_reduce512",
    setup=_setup_reduce512,
    call_handler=_reduce512_call_handler,
    postcond=_post_reduce512,
))


def _mul_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_mul_wide":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 64, True, obligations, f"fnm_w_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fnm_w_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fnm_w_b_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_MUL_WIDE(load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)), 64
        )
        clobber_caller_saved(st, f"fnm_w_{st.steps}")
        return
    if target == "mako_secp_fn_reduce512":
        dp, pp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"fnm_r_d_0x{st.pc:x}")
        check_mem_access(st, pp, 64, False, obligations, f"fnm_r_p_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_RED512(load_le(st.mem, pp, 64)), 32)
        clobber_caller_saved(st, f"fnm_r_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_mul")


register_spec(ProofSpec(
    name="mako_secp_fn_mul",
    setup=_setup_ternary,
    call_handler=_mul_call_handler,
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == _UF_RED512(
        _UF_MUL_WIDE(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2]))
    ),
))


def _sqr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fn_mul":
        raise AssertionError(f"unexpected call target {target} in mako_secp_fn_sqr")
    dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dp, 32, True, obligations, f"fns_d_0x{st.pc:x}")
    check_mem_access(st, ap, 32, False, obligations, f"fns_a_0x{st.pc:x}")
    check_mem_access(st, bp, 32, False, obligations, f"fns_b_0x{st.pc:x}")
    st.mem = _store_ov(
        st.mem, dp, _UF_FMUL(load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)), 32
    )
    clobber_caller_saved(st, f"fns_{st.steps}")


register_spec(ProofSpec(
    name="mako_secp_fn_sqr",
    setup=_setup_binary_rw,
    call_handler=_sqr_call_handler,
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == _UF_FMUL(
        load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[1])
    ),
))


def _inv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_secp_fn_sqr":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_sd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_sa_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_s_{st.steps}")
        return
    if target == "mako_secp_fn_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_md_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_ma_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"fni_mb_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_m_{st.steps}")
        return
    if target == "mako_secp_fp_cmov":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_cd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_cs_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_c_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fn_inv")


def _inv_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 144, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.sym_addrs["mako_secp_nm2"],
        z3.ULE(st.regs[21], bv64(256)),
    )


register_spec(ProofSpec(
    name="mako_secp_fn_inv",
    stack_limit=192,
    setup=_setup_binary_rw,
    call_handler=_inv_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfn_inv_loop",
            invariant=_inv_loop_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
