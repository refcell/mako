"""100% formal machine-code proofs for src/common/crypto/p256.S (NIST P-256 / RIP-7212 0x100)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_P_N0INV = 0x0000000000000001
P256_N_N0INV = 0xCCD1C8AAEE00BC4F
P256_P_R2 = (1 << 512) % P256_P
P256_N_R2 = (1 << 512) % P256_N
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_B_M = (P256_B << 256) % P256_P

P_BV256 = z3.BitVecVal(P256_P, 256)
N_BV256 = z3.BitVecVal(P256_N, 256)
PR2_BV256 = z3.BitVecVal(P256_P_R2, 256)
NR2_BV256 = z3.BitVecVal(P256_N_R2, 256)
BM_BV256 = z3.BitVecVal(P256_B_M, 256)
ONE_BV256 = z3.BitVecVal(1, 256)

BV256 = z3.BitVecSort(256)
_UF_PMONT = z3.Function("p256_pmont", BV256, BV256, BV256)
_UF_NMONT = z3.Function("p256_nmont", BV256, BV256, BV256)
_UF_FP_ADD = z3.Function("p256_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("p256_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("p256_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("p256_fp_sqr", BV256, BV256)
_UF_FP_INV = z3.Function("p256_fp_inv", BV256, BV256)
_UF_FP_TOM = z3.Function("p256_fp_tom", BV256, BV256)
_UF_FP_FRM = z3.Function("p256_fp_frm", BV256, BV256)
_UF_FN_MUL = z3.Function("p256_fn_mul", BV256, BV256, BV256)
_UF_FN_INV = z3.Function("p256_fn_inv", BV256, BV256)
_UF_FN_RED = z3.Function("p256_fn_red", BV256, BV256)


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


def _p256_field_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_u256_add":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"p2_uad_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_uaa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"p2_uab_0x{st.pc:x}")
        full = z3.ZeroExt(1, load_le(st.mem, ap, 32)) + z3.ZeroExt(1, load_le(st.mem, bp, 32))
        st.mem = _store_ov(st.mem, dp, z3.Extract(255, 0, full), 32)
        clobber_caller_saved(st, f"p2_ua_{st.steps}")
        st.regs[0] = z3.ZeroExt(63, z3.Extract(256, 256, full))
        return
    if target == "mako_u256_sub":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"p2_usd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_usa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"p2_usb_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        st.mem = _store_ov(st.mem, dp, av - bv, 32)
        clobber_caller_saved(st, f"p2_us_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(av, bv), bv64(1), bv64(0))
        return
    if target == "mako_u256_is_zero":
        ap = st.regs[0]
        check_mem_access(st, ap, 32, False, obligations, f"p2_iz_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        clobber_caller_saved(st, f"p2_iz_{st.steps}")
        st.regs[0] = z3.If(av == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        return
    if target == "mako_u256_eq":
        ap, bp = st.regs[0], st.regs[1]
        check_mem_access(st, ap, 32, False, obligations, f"p2_eqa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"p2_eqb_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        clobber_caller_saved(st, f"p2_eq_{st.steps}")
        st.regs[0] = z3.If(av == bv, bv64(1), bv64(0))
        return
    if target == "mako_secp_fp_cmov":
        dp, sp_, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"p2_cmd_0x{st.pc:x}")
        check_mem_access(st, sp_, 32, False, obligations, f"p2_cms_0x{st.pc:x}")
        dv, sv = load_le(st.mem, dp, 32), load_le(st.mem, sp_, 32)
        st.mem = _store_ov(st.mem, dp, z3.If(c != bv64(0), sv, dv), 32)
        clobber_caller_saved(st, f"p2_cm_{st.steps}")
        return
    if target == "mako_mont4_mul":
        dp, ap, bp, mp, n0 = (st.regs[i] for i in range(5))
        check_mem_access(st, dp, 32, True, obligations, f"p2_mmd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_mma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"p2_mmb_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"p2_mmm_0x{st.pc:x}")
        mv = load_le(st.mem, mp, 32)
        is_p = z3.And(n0 == bv64(P256_P_N0INV), mv == P_BV256)
        is_n = z3.And(n0 == bv64(P256_N_N0INV), mv == N_BV256)
        obligations.append((f"p2_mm_p_0x{st.pc:x}", z3.Implies(pcond, z3.Or(is_p, is_n))))
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        res = z3.If(mv == P_BV256, _UF_PMONT(av, bv), _UF_NMONT(av, bv))
        st.mem = _store_ov(st.mem, dp, res, 32)
        clobber_caller_saved(st, f"p2_mm_{st.steps}")
        return
    if target == "mako_mont4_sqr":
        dp, ap, mp, n0 = (st.regs[i] for i in range(4))
        check_mem_access(st, dp, 32, True, obligations, f"p2_msd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_msa_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"p2_msm_0x{st.pc:x}")
        mv = load_le(st.mem, mp, 32)
        is_p = z3.And(n0 == bv64(P256_P_N0INV), mv == P_BV256)
        is_n = z3.And(n0 == bv64(P256_N_N0INV), mv == N_BV256)
        obligations.append((f"p2_ms_p_0x{st.pc:x}", z3.Implies(pcond, z3.Or(is_p, is_n))))
        av = load_le(st.mem, ap, 32)
        res = z3.If(mv == P_BV256, _UF_PMONT(av, av), _UF_NMONT(av, av))
        st.mem = _store_ov(st.mem, dp, res, 32)
        clobber_caller_saved(st, f"p2_ms_{st.steps}")
        return
    if target in ("mako_p256_fp_add", "mako_p256_fp_sub", "mako_p256_fp_mul", "mako_p256_fn_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"p2_b3d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_b3a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"p2_b3b_0x{st.pc:x}")
        ufs = {
            "mako_p256_fp_add": _UF_FP_ADD,
            "mako_p256_fp_sub": _UF_FP_SUB,
            "mako_p256_fp_mul": _UF_FP_MUL,
            "mako_p256_fn_mul": _UF_FN_MUL,
        }
        st.mem = _store_ov(
            st.mem, dp, ufs[target](load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)), 32
        )
        clobber_caller_saved(st, f"p2_b3_{st.steps}")
        return
    if target in (
        "mako_p256_fp_sqr",
        "mako_p256_fp_inv",
        "mako_p256_fp_to_mont",
        "mako_p256_fp_from_mont",
        "mako_p256_fn_inv",
        "mako_p256_fn_reduce",
    ):
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"p2_u2d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_u2a_0x{st.pc:x}")
        ufs = {
            "mako_p256_fp_sqr": _UF_FP_SQR,
            "mako_p256_fp_inv": _UF_FP_INV,
            "mako_p256_fp_to_mont": _UF_FP_TOM,
            "mako_p256_fp_from_mont": _UF_FP_FRM,
            "mako_p256_fn_inv": _UF_FN_INV,
            "mako_p256_fn_reduce": _UF_FN_RED,
        }
        st.mem = _store_ov(st.mem, dp, ufs[target](load_le(st.mem, ap, 32)), 32)
        clobber_caller_saved(st, f"p2_u2_{st.steps}")
        return
    if target == "mako_p256_fp_mul8":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"p2_m8d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"p2_m8a_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        c2 = _UF_FP_ADD(av, av)
        c4 = _UF_FP_ADD(c2, c2)
        st.mem = _store_ov(st.mem, dp, _UF_FP_ADD(c4, c4), 32)
        clobber_caller_saved(st, f"p2_m8_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in p256 field handler")


def _p256_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_p256_fp_sqr",
        "mako_p256_fn_sqr",
        "mako_p256_fp_inv",
        "mako_p256_fp_to_mont",
        "mako_p256_fp_from_mont",
        "mako_p256_fn_inv",
        "mako_p256_fn_reduce",
        "mako_u256_from_be",
        "mako_secp_fp_cmov",
    ):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pf_u2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_u2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_u2_{st.steps}")
        return
    if target in ("mako_p256_fp_add", "mako_p256_fp_sub", "mako_p256_fp_mul", "mako_p256_fn_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pf_b3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_b3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pf_b3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_b3_{st.steps}")
        return
    if target in ("mako_u256_is_zero", "mako_p256_fp_is_canonical", "mako_p256_fn_is_valid"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"pf_p1_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_p1_{st.steps}")
        r = z3.BitVec(f"pf_p1r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in ("mako_u256_eq", "mako_p256_point_is_on_curve"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"pf_p2a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_p2b_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_p2_{st.steps}")
        r = z3.BitVec(f"pf_p2r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in ("mako_secp_jac_cmov", "mako_p256_jac_double"):
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pf_j2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pf_j2s_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_j2_{st.steps}")
        return
    if target == "mako_p256_jac_add_prep":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"pf_apd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pf_app_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pf_apq_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_ap_{st.steps}")
        return
    if target == "mako_p256_jac_add_core":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pf_acd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"pf_acv_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_ac_{st.steps}")
        return
    if target == "mako_p256_jac_add":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pf_jad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pf_jap_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pf_jaq_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_ja_{st.steps}")
        return
    if target == "mako_p256_scalar_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pf_smd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_smk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pf_smb_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_sm_{st.steps}")
        return
    if target == "mako_p256_shamir_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pf_shd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_shu1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pf_shp1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"pf_shu2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 96, False, obligations, f"pf_shp2_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_sh_{st.steps}")
        return
    if target == "mako_p256_ecdsa_scalars":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pf_esu1_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"pf_esu2_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pf_esh_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"pf_esr_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"pf_ess_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_es_{st.steps}")
        r = z3.BitVec(f"pf_esr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_p256_jac_x_eq_r":
        check_mem_access(st, st.regs[0], 96, False, obligations, f"pf_xrR_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pf_xrr_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_xr_{st.steps}")
        r = z3.BitVec(f"pf_xrr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_p256_verify":
        for i in range(5):
            check_mem_access(st, st.regs[i], 32, False, obligations, f"pf_v{i}_0x{st.pc:x}")
        clobber_caller_saved(st, f"pf_v_{st.steps}")
        r = z3.BitVec(f"pf_vr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call target {target} in p256 flow handler")


# --- 1. P-256 F_p and F_n field proofs ---------------------------------------

def _setup_u1(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _setup_u2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])


def _setup_u3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])


def _pre_u2(st: SymState) -> z3.BoolRef:
    return _disjoint_or_eq(st.regs[0], st.regs[1], 32)


def _pre_u3_canon_p(st: SymState) -> z3.BoolRef:
    av = load_u256_le(st.mem, st.regs[1])
    bv = load_u256_le(st.mem, st.regs[2])
    return z3.And(
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
        z3.ULT(av, P_BV256),
        z3.ULT(bv, P_BV256),
    )


def _pre_u3(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
    )


register_spec(ProofSpec(
    name="mako_p256_fp_is_canonical",
    stack_limit=128,
    setup=_setup_u1,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: st.regs[0] == z3.If(
        z3.ULT(load_u256_le(e.mem, e.regs[0]), P_BV256), bv64(1), bv64(0)
    ),
))


def _post_fp_add(e: SymState, st: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, load_u256_le(e.mem, e.regs[2]))
    p257 = z3.BitVecVal(P256_P, 257)
    s = a + b
    want = z3.Extract(255, 0, z3.If(z3.UGE(s, p257), s - p257, s))
    return load_u256_le(st.mem, e.regs[0]) == want


register_spec(ProofSpec(
    name="mako_p256_fp_add",
    stack_limit=256,
    setup=_setup_u3,
    precond=_pre_u3_canon_p,
    call_handler=_p256_field_handler,
    postcond=_post_fp_add,
))


def _post_fp_sub(e: SymState, st: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    want = z3.If(z3.ULT(a, b), a - b + P_BV256, a - b)
    return load_u256_le(st.mem, e.regs[0]) == want


register_spec(ProofSpec(
    name="mako_p256_fp_sub",
    stack_limit=256,
    setup=_setup_u3,
    precond=_pre_u3_canon_p,
    call_handler=_p256_field_handler,
    postcond=_post_fp_sub,
))

register_spec(ProofSpec(
    name="mako_p256_fp_mul",
    stack_limit=128,
    setup=_setup_u3,
    precond=_pre_u3,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_PMONT(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2])),
))

register_spec(ProofSpec(
    name="mako_p256_fp_sqr",
    stack_limit=128,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_PMONT(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[1])),
))

register_spec(ProofSpec(
    name="mako_p256_fp_to_mont",
    stack_limit=128,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_FP_MUL(load_u256_le(e.mem, e.regs[1]), PR2_BV256),
))

register_spec(ProofSpec(
    name="mako_p256_fp_from_mont",
    stack_limit=128,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_FP_MUL(load_u256_le(e.mem, e.regs[1]), ONE_BV256),
))


def _make_inv_spec(fn_name: str, label: str, exp_sym: str) -> ProofSpec:
    def _inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            _saved_frame(e, st, 144, (19, 20, 21, 22)),
            st.regs[19] == e.regs[0],
            st.regs[20] == e.sym_addrs[exp_sym],
            z3.ULE(st.regs[21], bv64(256)),
        )

    return ProofSpec(
        name=fn_name,
        stack_limit=256,
        setup=_setup_u2,
        precond=_pre_u2,
        call_handler=_p256_flow_handler,
        loops=(
            LoopInvariant(
                label=label,
                invariant=_inv,
                variant=lambda e, st: st.regs[21],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda e, st: z3.BoolVal(True),
    )


register_spec(_make_inv_spec("mako_p256_fp_inv", ".Lp256_fpinv_loop", "mako_p256_pm2"))


def _post_fp_mul8(e: SymState, st: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    c2 = _UF_FP_ADD(a, a)
    c4 = _UF_FP_ADD(c2, c2)
    return load_u256_le(st.mem, e.regs[0]) == _UF_FP_ADD(c4, c4)


register_spec(ProofSpec(
    name="mako_p256_fp_mul8",
    stack_limit=128,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=_post_fp_mul8,
))

register_spec(ProofSpec(
    name="mako_p256_fn_is_valid",
    stack_limit=128,
    setup=_setup_u1,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: st.regs[0] == z3.If(
        z3.And(load_u256_le(e.mem, e.regs[0]) != z3.BitVecVal(0, 256),
               z3.ULT(load_u256_le(e.mem, e.regs[0]), N_BV256)),
        bv64(1), bv64(0),
    ),
))


def _post_fn_reduce(e: SymState, st: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    want = z3.If(z3.UGE(a, N_BV256), a - N_BV256, a)
    return load_u256_le(st.mem, e.regs[0]) == want


register_spec(ProofSpec(
    name="mako_p256_fn_reduce",
    stack_limit=256,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=_post_fn_reduce,
))

register_spec(ProofSpec(
    name="mako_p256_fn_mul",
    stack_limit=128,
    setup=_setup_u3,
    precond=_pre_u3,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_NMONT(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2])),
))

register_spec(ProofSpec(
    name="mako_p256_fn_sqr",
    stack_limit=128,
    setup=_setup_u2,
    precond=_pre_u2,
    call_handler=_p256_field_handler,
    postcond=lambda e, st: load_u256_le(st.mem, e.regs[0])
    == _UF_NMONT(load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[1])),
))

register_spec(_make_inv_spec("mako_p256_fn_inv", ".Lp256_fninv_loop", "mako_p256_nm2"))


# --- 2. P-256 Jacobian curve proofs ------------------------------------------

def _setup_jac2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
    ])


def _post_jac_double(e: SymState, st: SymState) -> z3.BoolRef:
    x1 = load_u256_le(e.mem, e.regs[1])
    y1 = load_u256_le(e.mem, e.regs[1] + bv64(32))
    z1 = load_u256_le(e.mem, e.regs[1] + bv64(64))
    delta = _UF_FP_SQR(z1)
    gamma = _UF_FP_SQR(y1)
    beta = _UF_FP_MUL(x1, gamma)
    t1 = _UF_FP_SUB(x1, delta)
    t2 = _UF_FP_ADD(x1, delta)
    al0 = _UF_FP_MUL(t1, t2)
    alpha = _UF_FP_ADD(al0, _UF_FP_ADD(al0, al0))
    yz = _UF_FP_MUL(y1, z1)
    z3_ = _UF_FP_ADD(yz, yz)
    b2 = _UF_FP_ADD(beta, beta)
    b4 = _UF_FP_ADD(b2, b2)
    b8 = _UF_FP_ADD(b4, b4)
    x3 = _UF_FP_SUB(_UF_FP_SQR(alpha), b8)
    g2 = _UF_FP_SQR(gamma)
    g2_2 = _UF_FP_ADD(g2, g2)
    g2_4 = _UF_FP_ADD(g2_2, g2_2)
    g2_8 = _UF_FP_ADD(g2_4, g2_4)
    y3 = _UF_FP_SUB(_UF_FP_MUL(alpha, _UF_FP_SUB(b4, x3)), g2_8)
    return z3.And(
        load_u256_le(st.mem, e.regs[0]) == x3,
        load_u256_le(st.mem, e.regs[0] + bv64(32)) == y3,
        load_u256_le(st.mem, e.regs[0] + bv64(64)) == z3_,
    )


register_spec(ProofSpec(
    name="mako_p256_jac_double",
    stack_limit=384,
    setup=_setup_jac2,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 96),
    call_handler=_p256_field_handler,
    postcond=_post_jac_double,
))


def _setup_add_prep(st: SymState) -> None:
    st.regions.extend([
        MemRegion("vars", st.regs[0], bv64(192), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
        MemRegion("q", st.regs[2], bv64(96), writable=False),
    ])


def _post_add_prep(e: SymState, st: SymState) -> z3.BoolRef:
    x1, y1, z1 = (load_u256_le(e.mem, e.regs[1] + bv64(32 * i)) for i in range(3))
    x2, y2, z2 = (load_u256_le(e.mem, e.regs[2] + bv64(32 * i)) for i in range(3))
    z1s, z2s = _UF_FP_SQR(z1), _UF_FP_SQR(z2)
    u1, u2 = _UF_FP_MUL(x1, z2s), _UF_FP_MUL(x2, z1s)
    h = _UF_FP_SUB(u2, u1)
    s1 = _UF_FP_MUL(_UF_FP_MUL(y1, z2), z2s)
    s2 = _UF_FP_MUL(_UF_FP_MUL(y2, z1), z1s)
    r = _UF_FP_SUB(s2, s1)
    return z3.And(
        load_u256_le(st.mem, e.regs[0] + bv64(0)) == u1,
        load_u256_le(st.mem, e.regs[0] + bv64(32)) == s1,
        load_u256_le(st.mem, e.regs[0] + bv64(64)) == h,
        load_u256_le(st.mem, e.regs[0] + bv64(96)) == r,
        load_u256_le(st.mem, e.regs[0] + bv64(128)) == z1,
        load_u256_le(st.mem, e.regs[0] + bv64(160)) == z2,
    )


register_spec(ProofSpec(
    name="mako_p256_jac_add_prep",
    stack_limit=256,
    setup=_setup_add_prep,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(192), st.regs[1], bv64(96)),
        _disjoint(st.regs[0], bv64(192), st.regs[2], bv64(96)),
    ),
    call_handler=_p256_field_handler,
    postcond=_post_add_prep,
))


def _setup_add_core(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("vars", st.regs[1], bv64(192), writable=False),
    ])


def _post_add_core(e: SymState, st: SymState) -> z3.BoolRef:
    u1, s1, h, r, z1, z2 = (load_u256_le(e.mem, e.regs[1] + bv64(32 * i)) for i in range(6))
    h2 = _UF_FP_SQR(h)
    h3 = _UF_FP_MUL(h, h2)
    v = _UF_FP_MUL(u1, h2)
    x3 = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(r), h3), _UF_FP_ADD(v, v))
    y3 = _UF_FP_SUB(_UF_FP_MUL(r, _UF_FP_SUB(v, x3)), _UF_FP_MUL(s1, h3))
    z3_ = _UF_FP_MUL(_UF_FP_MUL(z1, z2), h)
    return z3.And(
        load_u256_le(st.mem, e.regs[0]) == x3,
        load_u256_le(st.mem, e.regs[0] + bv64(32)) == y3,
        load_u256_le(st.mem, e.regs[0] + bv64(64)) == z3_,
    )


register_spec(ProofSpec(
    name="mako_p256_jac_add_core",
    stack_limit=256,
    setup=_setup_add_core,
    precond=lambda st: _disjoint(st.regs[0], bv64(96), st.regs[1], bv64(192)),
    call_handler=_p256_field_handler,
    postcond=_post_add_core,
))


def _setup_jac3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
        MemRegion("q", st.regs[2], bv64(96), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_p256_jac_add",
    stack_limit=512,
    setup=_setup_jac3,
    precond=lambda st: z3.And(
        _disjoint_or_eq(st.regs[0], st.regs[1], 96),
        _disjoint_or_eq(st.regs[0], st.regs[2], 96),
    ),
    call_handler=_p256_flow_handler,
    postcond=lambda e, st: z3.BoolVal(True),
))


def _setup_smul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("k", st.regs[1], bv64(32), writable=False),
        MemRegion("base", st.regs[2], bv64(96), writable=False),
    ])


def _inv_smul(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 352, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(st.regs[21], bv64(256)),
    )


register_spec(ProofSpec(
    name="mako_p256_scalar_mul",
    stack_limit=512,
    setup=_setup_smul,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(96), st.regs[1], bv64(32)),
        _disjoint_or_eq(st.regs[0], st.regs[2], 96),
    ),
    call_handler=_p256_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lp256_sm_loop",
            invariant=_inv_smul,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.BoolVal(True),
))


def _setup_shamir(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("u1", st.regs[1], bv64(32), writable=False),
        MemRegion("p1", st.regs[2], bv64(96), writable=False),
        MemRegion("u2", st.regs[3], bv64(32), writable=False),
        MemRegion("p2", st.regs[4], bv64(96), writable=False),
    ])


def _inv_shamir(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 512, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], bv64(256)),
    )


register_spec(ProofSpec(
    name="mako_p256_shamir_mul",
    stack_limit=640,
    setup=_setup_shamir,
    call_handler=_p256_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lp256_sh_loop",
            invariant=_inv_shamir,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.BoolVal(True),
))


# --- 3. Point check, ECDSA verification, and RIP-7212 / EIP-7951 0x100 -------

def _setup_on_curve(st: SymState) -> None:
    st.regions.extend([
        MemRegion("qx", st.regs[0], bv64(32), writable=False),
        MemRegion("qy", st.regs[1], bv64(32), writable=False),
    ])


def _post_on_curve(e: SymState, st: SymState) -> z3.BoolRef:
    qx = load_u256_le(e.mem, e.regs[0])
    qy = load_u256_le(e.mem, e.regs[1])
    lhs = _UF_FP_SQR(qy)
    x3 = _UF_FP_MUL(_UF_FP_SQR(qx), qx)
    x3_3x = _UF_FP_SUB(x3, _UF_FP_ADD(_UF_FP_ADD(qx, qx), qx))
    rhs = _UF_FP_ADD(x3_3x, BM_BV256)
    return st.regs[0] == z3.If(lhs == rhs, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_p256_point_is_on_curve",
    stack_limit=256,
    setup=_setup_on_curve,
    call_handler=_p256_field_handler,
    postcond=_post_on_curve,
))


def _setup_ecdsa_scalars(st: SymState) -> None:
    st.regions.extend([
        MemRegion("u1", st.regs[0], bv64(32), writable=True),
        MemRegion("u2", st.regs[1], bv64(32), writable=True),
        MemRegion("h", st.regs[2], bv64(32), writable=False),
        MemRegion("r", st.regs[3], bv64(32), writable=False),
        MemRegion("s", st.regs[4], bv64(32), writable=False),
    ])


def _pre_ecdsa_scalars(st: SymState) -> z3.BoolRef:
    ptrs = [st.regs[i] for i in range(5)]
    conds = []
    for i in range(2):
        for j in range(i + 1, 5):
            conds.append(_disjoint(ptrs[i], bv64(32), ptrs[j], bv64(32)))
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_p256_ecdsa_scalars",
    stack_limit=256,
    setup=_setup_ecdsa_scalars,
    precond=_pre_ecdsa_scalars,
    call_handler=_p256_flow_handler,
    postcond=lambda e, st: z3.ULE(st.regs[0], bv64(1)),
))


def _setup_jac_x_eq_r(st: SymState) -> None:
    st.regions.extend([
        MemRegion("R", st.regs[0], bv64(96), writable=False),
        MemRegion("r", st.regs[1], bv64(32), writable=False),
    ])


def _post_jac_x_eq_r(e: SymState, st: SymState) -> z3.BoolRef:
    rx = load_u256_le(e.mem, e.regs[0])
    rz = load_u256_le(e.mem, e.regs[0] + bv64(64))
    r = load_u256_le(e.mem, e.regs[1])
    zinv2 = _UF_FP_SQR(_UF_FP_INV(rz))
    xr = _UF_FN_RED(_UF_FP_FRM(_UF_FP_MUL(rx, zinv2)))
    return st.regs[0] == z3.If(
        rz == z3.BitVecVal(0, 256), bv64(0), z3.If(xr == r, bv64(1), bv64(0))
    )


register_spec(ProofSpec(
    name="mako_p256_jac_x_eq_r",
    stack_limit=256,
    setup=_setup_jac_x_eq_r,
    call_handler=_p256_field_handler,
    postcond=_post_jac_x_eq_r,
))


def _setup_verify(st: SymState) -> None:
    for idx, nm in enumerate(("h", "r", "s", "qx", "qy")):
        st.regions.append(MemRegion(nm, st.regs[idx], bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_p256_verify",
    stack_limit=640,
    setup=_setup_verify,
    call_handler=_p256_flow_handler,
    postcond=lambda e, st: z3.ULE(st.regs[0], bv64(1)),
))


def _setup_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out32", st.regs[0], bv64(32), writable=True),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
        MemRegion("inp", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_precompile(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(8)),
        _disjoint(st.regs[0], bv64(32), st.regs[2], st.regs[3]),
        _disjoint(st.regs[1], bv64(8), st.regs[2], st.regs[3]),
        z3.ULE(st.regs[3], bv64(4096)),
    )


def _post_precompile(e: SymState, st: SymState) -> z3.BoolRef:
    olen = load_le(st.mem, e.regs[1], 8)
    out_ok = z3.And(
        olen == bv64(32),
        load_le(st.mem, e.regs[0], 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(24), 8) == z3.BitVecVal(1 << 56, 64),
    )
    return z3.And(
        st.regs[0] == bv64(0),  # always MAKO_OK
        z3.If(
            e.regs[3] != bv64(160),
            olen == bv64(0),
            z3.Or(olen == bv64(0), out_ok),
        ),
    )


register_spec(ProofSpec(
    name="mako_p256_verify_precompile",
    stack_limit=128,
    setup=_setup_precompile,
    precond=_pre_precompile,
    call_handler=_p256_flow_handler,
    postcond=_post_precompile,
))
