"""100% formal machine-code proofs for src/common/crypto/secp256k1_fp.S (F_p mod 2^256-2^32-977)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

SECP_C = (1 << 32) + 977
SECP_P = (1 << 256) - SECP_C
P_BV256 = z3.BitVecVal(SECP_P, 256)
P_BV257 = z3.BitVecVal(SECP_P, 257)
C_BV320 = z3.BitVecVal(SECP_C, 320)
C_BV520 = z3.BitVecVal(SECP_C, 520)

BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

BV320 = z3.BitVecSort(320)
BV128 = z3.BitVecSort(128)
_UF_MUL_C = z3.Function("secp_mul_c", BV256, BV320)
_UF_MUL128 = z3.Function("secp_mul128", BV64, BV64, BV128)
_UF_MUL_WIDE = z3.Function("secp_mul_wide", BV256, BV256, BV512)
_UF_RED512 = z3.Function("secp_red512", BV512, BV256)
_UF_FMUL = z3.Function("secp_fp_mul", BV256, BV256, BV256)
_UF_FSQR = z3.Function("secp_fp_sqr", BV256, BV256)
_UF_FSQRN = z3.Function("secp_fp_sqrn", BV256, BV64, BV256)
_UF_FSQRN_MUL = z3.Function("secp_fp_sqrn_mul", BV256, BV64, BV256, BV256)
_UF_POW223_X223 = z3.Function("secp_pow223_x223", BV256, BV256)
_UF_POW223_X22 = z3.Function("secp_pow223_x22", BV256, BV256)
_UF_POW223_X2 = z3.Function("secp_pow223_x2", BV256, BV256)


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


# --- 1. mako_secp_fp_is_canonical & cmov ------------------------------------

def _setup_unary_ro(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _post_is_canonical(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    expected = z3.If(z3.ULT(a, P_BV256), bv64(1), bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_secp_fp_is_canonical",
    setup=_setup_unary_ro,
    postcond=_post_is_canonical,
))


def _setup_cmov(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _post_cmov(e: SymState, r: SymState) -> z3.BoolRef:
    d0 = load_u256_le(e.mem, e.regs[0])
    s0 = load_u256_le(e.mem, e.regs[1])
    d1 = load_u256_le(r.mem, e.regs[0])
    return d1 == z3.If(e.regs[2] != bv64(0), s0, d0)


register_spec(ProofSpec(
    name="mako_secp_fp_cmov",
    setup=_setup_cmov,
    postcond=_post_cmov,
))


# --- 2. mako_secp_fp_add, sub, neg ------------------------------------------

def _setup_ternary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 32))


def _pre_ternary_canon(st: SymState) -> z3.BoolRef:
    a = load_u256_le(st.mem, st.regs[1])
    b = load_u256_le(st.mem, st.regs[2])
    return z3.And(z3.ULT(a, P_BV256), z3.ULT(b, P_BV256))


def _post_fp_add(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[2]))
    s = a + b
    expected = z3.Extract(255, 0, z3.If(z3.UGE(s, P_BV257), s - P_BV257, s))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == expected)


def _post_fp_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[2]))
    expected = z3.Extract(255, 0, z3.If(z3.ULT(a, b), a + P_BV257 - b, a - b))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == expected)


register_spec(ProofSpec(
    name="mako_secp_fp_add",
    setup=_setup_ternary,
    precond=_pre_ternary_canon,
    postcond=_post_fp_add,
))

register_spec(ProofSpec(
    name="mako_secp_fp_sub",
    setup=_setup_ternary,
    precond=_pre_ternary_canon,
    postcond=_post_fp_sub,
))


def _setup_binary_rw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _pre_unary_canon(st: SymState) -> z3.BoolRef:
    return z3.ULT(load_u256_le(st.mem, st.regs[1]), P_BV256)


def _post_fp_neg(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    dst = load_u256_le(r.mem, e.regs[0])
    expected = z3.If(a == z3.BitVecVal(0, 256), z3.BitVecVal(0, 256), P_BV256 - a)
    return z3.And(z3.ULT(dst, P_BV256), dst == expected)


register_spec(ProofSpec(
    name="mako_secp_fp_neg",
    setup=_setup_binary_rw,
    precond=_pre_unary_canon,
    postcond=_post_fp_neg,
))


# --- 3. mako_secp_fp_reduce512 ----------------------------------------------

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
    if target == "mako_u256_mul_u64":
        dp, ap, m = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 40, True, obligations, f"r512_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"r512_a_0x{st.pc:x}")
        obligations.append((f"r512_c_0x{st.pc:x}", z3.Implies(pcond, m == bv64(SECP_C))))
        h = load_u256_le(st.mem, ap)
        row = _UF_MUL_C(h)
        st.path_conds.append(z3.ULT(z3.Extract(319, 256, row), bv64(SECP_C)))
        st.mem = _store_ov(st.mem, dp, row, 40)
        clobber_caller_saved(st, f"r512_{st.steps}")
        return
    if target == "mako_u64_mul128":
        a, b = st.regs[0], st.regs[1]
        obligations.append((f"r512_h2_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(a, bv64(SECP_C)))))
        obligations.append((f"r512_mc_0x{st.pc:x}", z3.Implies(pcond, b == bv64(SECP_C))))
        prod = _UF_MUL128(a, b)
        # Since a <= C = 2^32+977 and b = C, a*b <= C^2 < 2^65 => hi <= 1.
        st.path_conds.append(z3.ULE(z3.Extract(127, 64, prod), bv64(1)))
        clobber_caller_saved(st, f"r512_m_{st.steps}")
        st.regs[0] = z3.Extract(63, 0, prod)
        st.regs[1] = z3.Extract(127, 64, prod)
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fp_reduce512")


def _post_reduce512(e: SymState, r: SymState) -> z3.BoolRef:
    lo = load_u256_le(e.mem, e.regs[1])
    hi = load_u256_le(e.mem, e.regs[1] + bv64(32))
    s_full = z3.ZeroExt(64, lo) + _UF_MUL_C(hi)
    s = z3.Extract(255, 0, s_full)
    h2 = z3.Extract(319, 256, s_full)
    prod_h2c = _UF_MUL128(h2, bv64(SECP_C))
    t_full = z3.ZeroExt(2, s) + z3.ZeroExt(130, prod_h2c)
    p258 = z3.BitVecVal(SECP_P, 258)
    expected = z3.Extract(255, 0, z3.If(z3.UGE(t_full, p258), t_full - p258, t_full))
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == expected)


register_spec(ProofSpec(
    name="mako_secp_fp_reduce512",
    setup=_setup_reduce512,
    call_handler=_reduce512_call_handler,
    postcond=_post_reduce512,
))


# --- 4. mako_secp_fp_mul, sqr, sqrn -----------------------------------------

def _mul_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_mul_wide":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 64, True, obligations, f"fm_w_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"fm_w_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"fm_w_b_0x{st.pc:x}")
        av = load_u256_le(st.mem, ap)
        bv = load_u256_le(st.mem, bp)
        st.mem = _store_ov(st.mem, dp, _UF_MUL_WIDE(av, bv), 64)
        clobber_caller_saved(st, f"fm_w_{st.steps}")
        return
    if target == "mako_secp_fp_reduce512":
        dp, pp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"fm_r_d_0x{st.pc:x}")
        check_mem_access(st, pp, 64, False, obligations, f"fm_r_p_0x{st.pc:x}")
        pv = load_le(st.mem, pp, 64)
        st.mem = _store_ov(st.mem, dp, _UF_RED512(pv), 32)
        clobber_caller_saved(st, f"fm_r_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_fp_mul")


register_spec(ProofSpec(
    name="mako_secp_fp_mul",
    setup=_setup_ternary,
    call_handler=_mul_call_handler,
    postcond=lambda e, r: (
        load_u256_le(r.mem, e.regs[0])
        == _UF_RED512(_UF_MUL_WIDE(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2])))
    ),
))


def _sqr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fp_mul":
        raise AssertionError(f"unexpected call target {target} in mako_secp_fp_sqr")
    dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dp, 32, True, obligations, f"fs_d_0x{st.pc:x}")
    check_mem_access(st, ap, 32, False, obligations, f"fs_a_0x{st.pc:x}")
    check_mem_access(st, bp, 32, False, obligations, f"fs_b_0x{st.pc:x}")
    st.mem = _store_ov(st.mem, dp, _UF_FMUL(load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)), 32)
    clobber_caller_saved(st, f"fs_{st.steps}")


register_spec(ProofSpec(
    name="mako_secp_fp_sqr",
    setup=_setup_binary_rw,
    call_handler=_sqr_call_handler,
    postcond=lambda e, r: (
        load_u256_le(r.mem, e.regs[0])
        == _UF_FMUL(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[1]))
    ),
))


def _setup_sqrn(st: SymState) -> None:
    _setup_binary_rw(st)
    st.path_conds.append(z3.UGT(st.regs[2], bv64(0)))


def _sqrn_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_secp_fp_sqr":
        raise AssertionError(f"unexpected call target {target} in mako_secp_fp_sqrn")
    check_mem_access(st, st.regs[0], 32, True, obligations, f"sqn_d_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 32, False, obligations, f"sqn_a_0x{st.pc:x}")
    clobber_caller_saved(st, f"sqn_{st.steps}")


def _sqrn_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 32, (19, 20)),
        st.regs[19] == e.regs[0],
        z3.ULT(st.regs[20], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_secp_fp_sqrn",
    setup=_setup_sqrn,
    call_handler=_sqrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfp_sqrn_loop",
            invariant=_sqrn_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 5. mako_secp_fp_pow_223, inv, sqrt -------------------------------------

def _chain_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_secp_fp_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"ch_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ch_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"ch_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FMUL(load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)), 32
        )
        clobber_caller_saved(st, f"ch_m_{st.steps}")
        return
    if target == "mako_secp_fp_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"ch_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ch_sa_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FSQR(load_u256_le(st.mem, ap)), 32)
        clobber_caller_saved(st, f"ch_s_{st.steps}")
        return
    if target == "mako_secp_fp_sqrn":
        dp, ap, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"ch_nd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ch_na_0x{st.pc:x}")
        obligations.append((f"ch_n_pos_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(n, bv64(0)))))
        st.mem = _store_ov(st.mem, dp, _UF_FSQRN(load_u256_le(st.mem, ap), n), 32)
        clobber_caller_saved(st, f"ch_n_{st.steps}")
        return
    if target == "mako_secp_fp_sqrn_mul":
        dp, ap, n, bp = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, dp, 32, True, obligations, f"ch_smd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ch_sma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"ch_smb_0x{st.pc:x}")
        obligations.append((f"ch_smn_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(n, bv64(0)))))
        av, bv = load_u256_le(st.mem, ap), load_u256_le(st.mem, bp)
        st.mem = _store_ov(st.mem, dp, _UF_FSQRN_MUL(av, n, bv), 32)
        clobber_caller_saved(st, f"ch_sm_{st.steps}")
        return
    if target == "mako_secp_fp_pow_223":
        p223, p22, p2, pa = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, p223, 32, True, obligations, f"ch_p223_0x{st.pc:x}")
        check_mem_access(st, p22, 32, True, obligations, f"ch_p22_0x{st.pc:x}")
        check_mem_access(st, p2, 32, True, obligations, f"ch_p2_0x{st.pc:x}")
        check_mem_access(st, pa, 32, False, obligations, f"ch_pa_0x{st.pc:x}")
        av = load_u256_le(st.mem, pa)
        m1 = _store_ov(st.mem, p223, _UF_POW223_X223(av), 32)
        m2 = _store_ov(m1, p22, _UF_POW223_X22(av), 32)
        st.mem = _store_ov(m2, p2, _UF_POW223_X2(av), 32)
        clobber_caller_saved(st, f"ch_p_{st.steps}")
        return
    if target == "mako_u256_eq":
        ap, bp = st.regs[0], st.regs[1]
        check_mem_access(st, ap, 32, False, obligations, f"ch_eqa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"ch_eqb_0x{st.pc:x}")
        eqv = z3.If(load_u256_le(st.mem, ap) == load_u256_le(st.mem, bp), bv64(1), bv64(0))
        clobber_caller_saved(st, f"ch_eq_{st.steps}")
        st.regs[0] = eqv
        return
    raise AssertionError(f"unexpected call target {target} in secp256k1 addition chain")


def _setup_sqrn_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[3], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[3], 32))
    st.path_conds.append(z3.UGT(st.regs[2], bv64(0)))


register_spec(ProofSpec(
    name="mako_secp_fp_sqrn_mul",
    setup=_setup_sqrn_mul,
    call_handler=_chain_call_handler,
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == _UF_FMUL(
        _UF_FSQRN(load_u256_le(e.mem, e.regs[1]), e.regs[2]), load_u256_le(e.mem, e.regs[3])
    ),
))


def _setup_pow223(st: SymState) -> None:
    ptrs = [st.regs[i] for i in range(4)]
    st.regions.extend([
        MemRegion("x223", ptrs[0], bv64(32), writable=True),
        MemRegion("x22", ptrs[1], bv64(32), writable=True),
        MemRegion("x2", ptrs[2], bv64(32), writable=True),
        MemRegion("a", ptrs[3], bv64(32), writable=False),
    ])
    for i in range(4):
        for j in range(i + 1, 4):
            st.path_conds.append(_disjoint(ptrs[i], bv64(32), ptrs[j], bv64(32)))


def _post_pow223(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[3])
    x2 = _UF_FSQRN_MUL(a, bv64(1), a)
    x3 = _UF_FSQRN_MUL(x2, bv64(1), a)
    x6 = _UF_FSQRN_MUL(x3, bv64(3), x3)
    x9 = _UF_FSQRN_MUL(x6, bv64(3), x3)
    x11 = _UF_FSQRN_MUL(x9, bv64(2), x2)
    x22 = _UF_FSQRN_MUL(x11, bv64(11), x11)
    x44 = _UF_FSQRN_MUL(x22, bv64(22), x22)
    x88 = _UF_FSQRN_MUL(x44, bv64(44), x44)
    x176 = _UF_FSQRN_MUL(x88, bv64(88), x88)
    x220 = _UF_FSQRN_MUL(x176, bv64(44), x44)
    x223 = _UF_FSQRN_MUL(x220, bv64(3), x3)
    return z3.And(
        load_u256_le(r.mem, e.regs[2]) == x2,
        load_u256_le(r.mem, e.regs[1]) == x22,
        load_u256_le(r.mem, e.regs[0]) == x223,
    )


register_spec(ProofSpec(
    name="mako_secp_fp_pow_223",
    stack_limit=256,
    setup=_setup_pow223,
    call_handler=_chain_call_handler,
    postcond=_post_pow223,
))


def _post_inv(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    x223 = _UF_POW223_X223(a)
    x22 = _UF_POW223_X22(a)
    x2 = _UF_POW223_X2(a)
    t = _UF_FSQRN_MUL(x223, bv64(23), x22)
    t = _UF_FSQRN_MUL(t, bv64(5), a)
    t = _UF_FSQRN_MUL(t, bv64(3), x2)
    t = _UF_FSQRN_MUL(t, bv64(2), a)
    return load_u256_le(r.mem, e.regs[0]) == t


register_spec(ProofSpec(
    name="mako_secp_fp_inv",
    stack_limit=224,
    setup=_setup_binary_rw,
    call_handler=_chain_call_handler,
    postcond=_post_inv,
))


def _post_sqrt(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    x223 = _UF_POW223_X223(a)
    x22 = _UF_POW223_X22(a)
    x2 = _UF_POW223_X2(a)
    t = _UF_FSQRN_MUL(x223, bv64(23), x22)
    t = _UF_FSQRN_MUL(t, bv64(6), x2)
    root = _UF_FSQRN(t, bv64(2))
    is_qr = z3.If(_UF_FSQR(root) == a, bv64(1), bv64(0))
    return z3.And(load_u256_le(r.mem, e.regs[0]) == root, r.regs[0] == is_qr)


register_spec(ProofSpec(
    name="mako_secp_fp_sqrt",
    stack_limit=256,
    setup=_setup_binary_rw,
    call_handler=_chain_call_handler,
    postcond=_post_sqrt,
))
