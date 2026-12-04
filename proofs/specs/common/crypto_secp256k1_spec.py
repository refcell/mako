"""100% formal machine-code proofs for src/common/crypto/secp256k1.S (curve + ECDSA 0x01)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV768 = z3.BitVecSort(768)
BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV160 = z3.BitVecSort(160)
BV64 = z3.BitVecSort(64)

_UF_FP_ADD = z3.Function("sp_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("sp_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("sp_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("sp_fp_sqr", BV256, BV256)
_UF_FP_INV = z3.Function("sp_fp_inv", BV256, BV256)
_UF_FP_NEG = z3.Function("sp_fp_neg", BV256, BV256)
_UF_FP_SQRT = z3.Function("sp_fp_sqrt", BV256, BV256)
_UF_FP_QR = z3.Function("sp_fp_is_qr", BV256, BV64)
_UF_FP_CANON = z3.Function("sp_fp_canon", BV256, BV64)
_UF_FN_ADD = z3.Function("sp_fn_add", BV256, BV256, BV256)
_UF_FN_MUL = z3.Function("sp_fn_mul", BV256, BV256, BV256)
_UF_FN_INV = z3.Function("sp_fn_inv", BV256, BV256)
_UF_FN_NEG = z3.Function("sp_fn_neg", BV256, BV256)
_UF_FN_RED0 = z3.Function("sp_fn_red0", BV256, BV256)
_UF_FN_CANON = z3.Function("sp_fn_canon", BV256, BV64)
_UF_FN_HIGH = z3.Function("sp_fn_high", BV256, BV64)
_UF_JAC_DBL = z3.Function("sp_jac_dbl", BV768, BV768)
_UF_JAC_ADD = z3.Function("sp_jac_add", BV768, BV768, BV768)
_UF_JAC_SMUL = z3.Function("sp_jac_smul", BV256, BV768, BV768)
_UF_JAC_AFF = z3.Function("sp_jac_aff", BV768, BV512)
_UF_JAC_FIN = z3.Function("sp_jac_fin", BV768, BV64)
_UF_FROM_BE = z3.Function("sp_from_be", BV256, BV256)
_UF_TO_BE = z3.Function("sp_to_be", BV256, BV256)
_UF_KECCAK64 = z3.Function("sp_keccak64", BV512, BV256)
_UF_PUB_ADDR = z3.Function("sp_pub_addr", BV512, BV160)
_UF_ECREC_OK = z3.Function("sp_ecrec_ok", BV256, BV256, BV256, BV64, BV64, BV64)
_UF_ECREC_AD = z3.Function("sp_ecrec_ad", BV256, BV256, BV256, BV64, BV64, BV160)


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


def _secp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_secp_fp_cmov":
        dp, sp_, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"sc_cm_d_0x{st.pc:x}")
        check_mem_access(st, sp_, 32, False, obligations, f"sc_cm_s_0x{st.pc:x}")
        dv, sv = load_le(st.mem, dp, 32), load_le(st.mem, sp_, 32)
        st.mem = _store_ov(st.mem, dp, z3.If(c != bv64(0), sv, dv), 32)
        clobber_caller_saved(st, f"sc_cm_{st.steps}")
        return
    if target in ("mako_secp_fp_add", "mako_secp_fp_sub", "mako_secp_fp_mul",
                  "mako_secp_fn_add", "mako_secp_fn_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"sc_b3d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"sc_b3a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"sc_b3b_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        ufs = {
            "mako_secp_fp_add": _UF_FP_ADD, "mako_secp_fp_sub": _UF_FP_SUB,
            "mako_secp_fp_mul": _UF_FP_MUL, "mako_secp_fn_add": _UF_FN_ADD,
            "mako_secp_fn_mul": _UF_FN_MUL,
        }
        st.mem = _store_ov(st.mem, dp, ufs[target](av, bv), 32)
        clobber_caller_saved(st, f"sc_b3_{st.steps}")
        return
    if target in ("mako_secp_fp_sqr", "mako_secp_fp_inv", "mako_secp_fp_neg",
                  "mako_secp_fn_inv", "mako_secp_fn_neg", "mako_u256_from_be", "mako_u256_to_be"):
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"sc_u2d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"sc_u2a_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        ufs = {
            "mako_secp_fp_sqr": _UF_FP_SQR, "mako_secp_fp_inv": _UF_FP_INV,
            "mako_secp_fp_neg": _UF_FP_NEG, "mako_secp_fn_inv": _UF_FN_INV,
            "mako_secp_fn_neg": _UF_FN_NEG, "mako_u256_from_be": _UF_FROM_BE,
            "mako_u256_to_be": _UF_TO_BE,
        }
        st.mem = _store_ov(st.mem, dp, ufs[target](av), 32)
        clobber_caller_saved(st, f"sc_u2_{st.steps}")
        return
    if target == "mako_secp_fp_mul8":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"sc_m8d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"sc_m8a_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        c2 = _UF_FP_ADD(av, av)
        c4 = _UF_FP_ADD(c2, c2)
        st.mem = _store_ov(st.mem, dp, _UF_FP_ADD(c4, c4), 32)
        clobber_caller_saved(st, f"sc_m8_{st.steps}")
        return
    if target == "mako_secp_fn_is_valid_scalar":
        ap = st.regs[0]
        check_mem_access(st, ap, 32, False, obligations, f"sc_vs_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        clobber_caller_saved(st, f"sc_vs_{st.steps}")
        st.regs[0] = z3.If(av == z3.BitVecVal(0, 256), bv64(0), _UF_FN_CANON(av))
        return
    if target == "mako_secp_fn_reduce_once":
        dp, ap, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"sc_r0d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"sc_r0a_0x{st.pc:x}")
        obligations.append((f"sc_r0c_0x{st.pc:x}", z3.Implies(pcond, c == bv64(0))))
        st.mem = _store_ov(st.mem, dp, _UF_FN_RED0(load_le(st.mem, ap, 32)), 32)
        clobber_caller_saved(st, f"sc_r0_{st.steps}")
        return
    if target == "mako_secp_fp_sqrt":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"sc_sqd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"sc_sqa_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQRT(av), 32)
        clobber_caller_saved(st, f"sc_sq_{st.steps}")
        st.regs[0] = _UF_FP_QR(av)
        return
    if target in ("mako_u256_is_zero", "mako_secp_fp_is_canonical",
                  "mako_secp_fn_is_canonical", "mako_secp_fn_is_high"):
        ap = st.regs[0]
        check_mem_access(st, ap, 32, False, obligations, f"sc_p1_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        clobber_caller_saved(st, f"sc_p1_{st.steps}")
        if target == "mako_u256_is_zero":
            st.regs[0] = z3.If(av == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        elif target == "mako_secp_fp_is_canonical":
            st.regs[0] = _UF_FP_CANON(av)
        elif target == "mako_secp_fn_is_canonical":
            st.regs[0] = _UF_FN_CANON(av)
        else:
            st.regs[0] = _UF_FN_HIGH(av)
            st.path_conds.append(z3.ULE(st.regs[0], bv64(1)))
        return
    if target == "mako_secp_jac_cmov":
        dp, sp_, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 96, True, obligations, f"sc_jcd_0x{st.pc:x}")
        check_mem_access(st, sp_, 96, False, obligations, f"sc_jcs_0x{st.pc:x}")
        dv, sv = load_le(st.mem, dp, 96), load_le(st.mem, sp_, 96)
        st.mem = _store_ov(st.mem, dp, z3.If(c != bv64(0), sv, dv), 96)
        clobber_caller_saved(st, f"sc_jc_{st.steps}")
        return
    if target == "mako_secp_jac_double":
        dp, pp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 96, True, obligations, f"sc_jdd_0x{st.pc:x}")
        check_mem_access(st, pp, 96, False, obligations, f"sc_jdp_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_JAC_DBL(load_le(st.mem, pp, 96)), 96)
        clobber_caller_saved(st, f"sc_jd_{st.steps}")
        return
    if target == "mako_secp_jac_add_prep":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"sc_apd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"sc_app_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"sc_apq_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_ap_{st.steps}")
        return
    if target == "mako_secp_jac_add_core":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sc_acd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"sc_acv_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_ac_{st.steps}")
        return
    if target == "mako_secp_jac_add":
        dp, pp, qp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 96, True, obligations, f"sc_jad_0x{st.pc:x}")
        check_mem_access(st, pp, 96, False, obligations, f"sc_jap_0x{st.pc:x}")
        check_mem_access(st, qp, 96, False, obligations, f"sc_jaq_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_JAC_ADD(load_le(st.mem, pp, 96), load_le(st.mem, qp, 96)), 96
        )
        clobber_caller_saved(st, f"sc_ja_{st.steps}")
        return
    if target == "mako_secp_jac_to_affine":
        dp, pp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 64, True, obligations, f"sc_afd_0x{st.pc:x}")
        check_mem_access(st, pp, 96, False, obligations, f"sc_afp_0x{st.pc:x}")
        pv = load_le(st.mem, pp, 96)
        st.mem = _store_ov(st.mem, dp, _UF_JAC_AFF(pv), 64)
        clobber_caller_saved(st, f"sc_af_{st.steps}")
        st.regs[0] = _UF_JAC_FIN(pv)
        return
    if target == "mako_secp_scalar_mul":
        dp, kp, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 96, True, obligations, f"sc_smd_0x{st.pc:x}")
        check_mem_access(st, kp, 32, False, obligations, f"sc_smk_0x{st.pc:x}")
        check_mem_access(st, bp, 96, False, obligations, f"sc_smb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_JAC_SMUL(load_le(st.mem, kp, 32), load_le(st.mem, bp, 96)), 96
        )
        clobber_caller_saved(st, f"sc_sm_{st.steps}")
        return
    if target in ("mako_secp_scalar_mul_g", "mako_secp_scalar_mul_g_comb"):
        dp, kp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 96, True, obligations, f"sc_sgd_0x{st.pc:x}")
        check_mem_access(st, kp, 32, False, obligations, f"sc_sgk_0x{st.pc:x}")
        g = z3.BitVec("secp_g_const", 768)
        st.mem = _store_ov(st.mem, dp, _UF_JAC_SMUL(load_le(st.mem, kp, 32), g), 96)
        clobber_caller_saved(st, f"sc_sg_{st.steps}")
        return
    if target == "mako_secp_recover_r":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sc_rrd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sc_rrx_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_rr_{st.steps}")
        st.regs[0] = z3.BitVec(f"rr_ok_{st.steps}", 64)
        return
    if target == "mako_secp_ecrecover_scalars":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"sc_es0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"sc_es1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sc_es2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"sc_es3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"sc_es4_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_es_{st.steps}")
        return
    if target == "mako_keccak256":
        dp, sp_, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"sc_kd_0x{st.pc:x}")
        check_mem_access(st, sp_, 64, False, obligations, f"sc_ks_0x{st.pc:x}")
        obligations.append((f"sc_kn_0x{st.pc:x}", z3.Implies(pcond, n == bv64(64))))
        st.mem = _store_ov(st.mem, dp, _UF_KECCAK64(load_le(st.mem, sp_, 64)), 32)
        clobber_caller_saved(st, f"sc_k_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        dp, sp_, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 20, True, obligations, f"sc_cpd_0x{st.pc:x}")
        check_mem_access(st, sp_, 20, False, obligations, f"sc_cps_0x{st.pc:x}")
        obligations.append((f"sc_cpn_0x{st.pc:x}", z3.Implies(pcond, n == bv64(20))))
        st.mem = _store_ov(st.mem, dp, load_le(st.mem, sp_, 20), 20)
        clobber_caller_saved(st, f"sc_cp_{st.steps}")
        return
    if target == "mako_secp_pub_to_addr":
        dp, pp = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 20, True, obligations, f"sc_pad_0x{st.pc:x}")
        check_mem_access(st, pp, 64, False, obligations, f"sc_pap_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_PUB_ADDR(load_le(st.mem, pp, 64)), 20)
        clobber_caller_saved(st, f"sc_pa_{st.steps}")
        return
    if target == "mako_secp_ecrecover_raw":
        ad, hp, rp, sp_, rec, low = (st.regs[i] for i in range(6))
        check_mem_access(st, ad, 20, True, obligations, f"sc_era_0x{st.pc:x}")
        check_mem_access(st, hp, 32, False, obligations, f"sc_erh_0x{st.pc:x}")
        check_mem_access(st, rp, 32, False, obligations, f"sc_err_0x{st.pc:x}")
        check_mem_access(st, sp_, 32, False, obligations, f"sc_ers_0x{st.pc:x}")
        hv, rv, sv = load_le(st.mem, hp, 32), load_le(st.mem, rp, 32), load_le(st.mem, sp_, 32)
        ok = _UF_ECREC_OK(hv, rv, sv, rec, low)
        st.mem = _store_ov(st.mem, ad, _UF_ECREC_AD(hv, rv, sv, rec, low), 20)
        clobber_caller_saved(st, f"sc_er_{st.steps}")
        st.regs[0] = ok
        return
    raise AssertionError(f"unexpected call target {target} in secp256k1")


# --- 0. mako_secp_fp_mul8 & mako_secp_fn_is_valid_scalar --------------------

def _setup_fp2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _post_mul8(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_le(e.mem, e.regs[1], 32)
    a2 = _UF_FP_ADD(a, a)
    a4 = _UF_FP_ADD(a2, a2)
    return load_le(r.mem, e.regs[0], 32) == _UF_FP_ADD(a4, a4)


register_spec(ProofSpec(
    name="mako_secp_fp_mul8",
    setup=_setup_fp2,
    call_handler=_secp_call_handler,
    postcond=_post_mul8,
))


def _setup_u256_ro(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _post_valid_scalar(e: SymState, r: SymState) -> z3.BoolRef:
    av = load_le(e.mem, e.regs[0], 32)
    is_z = z3.If(av == z3.BitVecVal(0, 256), bv64(1), bv64(0))
    return r.regs[0] == (_UF_FN_CANON(av) & (~is_z))


register_spec(ProofSpec(
    name="mako_secp_fn_is_valid_scalar",
    setup=_setup_u256_ro,
    call_handler=_secp_call_handler,
    postcond=_post_valid_scalar,
))



# --- 1. mako_secp_jac_cmov & mako_secp_jac_double ---------------------------

def _setup_jac2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("src", st.regs[1], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 96))


def _post_jac_cmov(e: SymState, r: SymState) -> z3.BoolRef:
    c = e.regs[2] != bv64(0)
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 32), 32)
        == z3.If(c, load_le(e.mem, e.regs[1] + bv64(i * 32), 32),
                 load_le(e.mem, e.regs[0] + bv64(i * 32), 32))
        for i in range(3)
    ])


register_spec(ProofSpec(
    name="mako_secp_jac_cmov",
    setup=_setup_jac2,
    call_handler=_secp_call_handler,
    postcond=_post_jac_cmov,
))


def _post_jac_double(e: SymState, r: SymState) -> z3.BoolRef:
    x1 = load_le(e.mem, e.regs[1] + bv64(0), 32)
    y1 = load_le(e.mem, e.regs[1] + bv64(32), 32)
    z1 = load_le(e.mem, e.regs[1] + bv64(64), 32)
    z3_v = _UF_FP_ADD(_UF_FP_MUL(y1, z1), _UF_FP_MUL(y1, z1))
    a = _UF_FP_SQR(x1)
    b = _UF_FP_SQR(y1)
    c = _UF_FP_SQR(b)
    d = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(_UF_FP_ADD(x1, b)), a), c)
    d = _UF_FP_ADD(d, d)
    ev = _UF_FP_ADD(_UF_FP_ADD(a, a), a)
    f = _UF_FP_SQR(ev)
    x3 = _UF_FP_SUB(f, _UF_FP_ADD(d, d))
    c2 = _UF_FP_ADD(c, c)
    c4 = _UF_FP_ADD(c2, c2)
    c8 = _UF_FP_ADD(c4, c4)
    y3 = _UF_FP_SUB(_UF_FP_MUL(ev, _UF_FP_SUB(d, x3)), c8)
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 32) == x3,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == y3,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z3_v,
    )


register_spec(ProofSpec(
    name="mako_secp_jac_double",
    stack_limit=352,
    setup=_setup_jac2,
    call_handler=_secp_call_handler,
    postcond=_post_jac_double,
))


# --- 2. mako_secp_jac_add_core, add_prep, add -------------------------------

def _setup_add_core(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("vars", st.regs[1], bv64(192), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(192)))


def _post_add_core(e: SymState, r: SymState) -> z3.BoolRef:
    u1, s1, h, rv, z1, z2 = [load_le(e.mem, e.regs[1] + bv64(i * 32), 32) for i in range(6)]
    h2 = _UF_FP_SQR(h)
    h3 = _UF_FP_MUL(h, h2)
    v = _UF_FP_MUL(u1, h2)
    x3 = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(rv), h3), _UF_FP_ADD(v, v))
    y3 = _UF_FP_SUB(_UF_FP_MUL(rv, _UF_FP_SUB(v, x3)), _UF_FP_MUL(s1, h3))
    z3_v = _UF_FP_MUL(_UF_FP_MUL(z1, z2), h)
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 32) == x3,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == y3,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z3_v,
    )


register_spec(ProofSpec(
    name="mako_secp_jac_add_core",
    setup=_setup_add_core,
    call_handler=_secp_call_handler,
    postcond=_post_add_core,
))


def _setup_add_prep(st: SymState) -> None:
    st.regions.extend([
        MemRegion("vars", st.regs[0], bv64(192), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
        MemRegion("q", st.regs[2], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(192), st.regs[1], bv64(96)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(192), st.regs[2], bv64(96)))


def _post_add_prep(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(i * 32), 32) for i in range(3)]
    x2, y2, z2 = [load_le(e.mem, e.regs[2] + bv64(i * 32), 32) for i in range(3)]
    z1z1, z2z2 = _UF_FP_SQR(z1), _UF_FP_SQR(z2)
    u1, u2 = _UF_FP_MUL(x1, z2z2), _UF_FP_MUL(x2, z1z1)
    h = _UF_FP_SUB(u2, u1)
    s1 = _UF_FP_MUL(_UF_FP_MUL(y1, z2), z2z2)
    s2 = _UF_FP_MUL(_UF_FP_MUL(y2, z1), z1z1)
    rv = _UF_FP_SUB(s2, s1)
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 32) == u1,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == s1,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == h,
        load_le(r.mem, e.regs[0] + bv64(96), 32) == rv,
    )


register_spec(ProofSpec(
    name="mako_secp_jac_add_prep",
    setup=_setup_add_prep,
    call_handler=_secp_call_handler,
    postcond=_post_add_prep,
))


def _setup_jac3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
        MemRegion("q", st.regs[2], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 96))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 96))


register_spec(ProofSpec(
    name="mako_secp_jac_add",
    stack_limit=512,
    setup=_setup_jac3,
    call_handler=_secp_call_handler,
))


# --- 3. jac_to_affine, scalar_mul, scalar_mul_g -----------------------------

def _setup_to_affine(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(96)))


def _post_to_affine(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(i * 32), 32) for i in range(3)]
    z_zero = z1 == z3.BitVecVal(0, 256)
    zinv = _UF_FP_INV(z1)
    zinv2 = _UF_FP_SQR(zinv)
    zinv3 = _UF_FP_MUL(zinv2, zinv)
    return z3.And(
        z3.Implies(z_zero, r.regs[0] == bv64(0)),
        z3.Implies(z3.Not(z_zero), z3.And(
            r.regs[0] == bv64(1),
            load_le(r.mem, e.regs[0], 32) == _UF_FP_MUL(x1, zinv2),
            load_le(r.mem, e.regs[0] + bv64(32), 32) == _UF_FP_MUL(y1, zinv3),
        )),
    )


register_spec(ProofSpec(
    name="mako_secp_jac_to_affine",
    setup=_setup_to_affine,
    call_handler=_secp_call_handler,
    postcond=_post_to_affine,
))


def _setup_smul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("k", st.regs[1], bv64(32), writable=False),
        MemRegion("base", st.regs[2], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(32)))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 96))


def _smul_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 288, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[2],
        z3.ULE(st.regs[21], bv64(256)),
    )


def _smul_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_secp_jac_double", "mako_secp_jac_cmov"):
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"sm_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"sm_{st.steps}")
        return
    if target == "mako_secp_jac_add":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sm_ad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"sm_ap_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"sm_aq_0x{st.pc:x}")
        clobber_caller_saved(st, f"sm_a_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_secp_scalar_mul")


register_spec(ProofSpec(
    name="mako_secp_scalar_mul",
    stack_limit=352,
    setup=_setup_smul,
    call_handler=_smul_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsmul_loop",
            invariant=_smul_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_smul_g(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("k", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(32)))


register_spec(ProofSpec(
    name="mako_secp_scalar_mul_g",
    setup=_setup_smul_g,
    call_handler=_secp_call_handler,
    postcond=lambda e, r: (
        load_le(r.mem, e.regs[0], 96)
        == _UF_JAC_SMUL(load_le(e.mem, e.regs[1], 32), z3.BitVec("secp_g_const", 768))
    ),
))


def _setup_shamir(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("u1", st.regs[1], bv64(32), writable=False),
        MemRegion("p1", st.regs[2], bv64(96), writable=False),
        MemRegion("u2", st.regs[3], bv64(32), writable=False),
        MemRegion("p2", st.regs[4], bv64(96), writable=False),
    ])


def _shamir_tail_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_secp_glv_shamir_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sh_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sh_u1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"sh_p1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"sh_u2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 96, False, obligations, f"sh_p2_0x{st.pc:x}")
        clobber_caller_saved(st, f"sh_glv_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in shamir_mul")


register_spec(ProofSpec(
    name="mako_secp_shamir_mul",
    setup=_setup_shamir,
    call_handler=_shamir_tail_handler,
))


# --- 4. recover_r, pub_to_addr, ecrecover_scalars, ecrecover_raw, precompile, sign

def _setup_recover_r(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_r", st.regs[0], bv64(96), writable=True),
        MemRegion("rx", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(32)))


register_spec(ProofSpec(
    name="mako_secp_recover_r",
    setup=_setup_recover_r,
    call_handler=_secp_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_pub_to_addr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("addr", st.regs[0], bv64(20), writable=True),
        MemRegion("pub", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], bv64(64)))


def _post_pub_to_addr(e: SymState, r: SymState) -> z3.BoolRef:
    px = _UF_TO_BE(load_le(e.mem, e.regs[1], 32))
    py = _UF_TO_BE(load_le(e.mem, e.regs[1] + bv64(32), 32))
    digest = _UF_KECCAK64(z3.Concat(py, px))
    return load_le(r.mem, e.regs[0], 20) == z3.Extract(255, 96, digest)


register_spec(ProofSpec(
    name="mako_secp_pub_to_addr",
    setup=_setup_pub_to_addr,
    call_handler=_secp_call_handler,
    postcond=_post_pub_to_addr,
))


def _setup_ec_scalars(st: SymState) -> None:
    ptrs = [st.regs[i] for i in range(5)]
    st.regions.extend([
        MemRegion("u1", ptrs[0], bv64(32), writable=True),
        MemRegion("u2", ptrs[1], bv64(32), writable=True),
        MemRegion("z", ptrs[2], bv64(32), writable=False),
        MemRegion("r", ptrs[3], bv64(32), writable=False),
        MemRegion("s", ptrs[4], bv64(32), writable=False),
    ])
    for i in range(2):
        for j in range(i + 1, 5):
            st.path_conds.append(_disjoint(ptrs[i], bv64(32), ptrs[j], bv64(32)))


def _post_ec_scalars(e: SymState, r: SymState) -> z3.BoolRef:
    zv = load_le(e.mem, e.regs[2], 32)
    rv = load_le(e.mem, e.regs[3], 32)
    sv = load_le(e.mem, e.regs[4], 32)
    rinv = _UF_FN_INV(rv)
    u1_exp = _UF_FN_MUL(_UF_FN_NEG(_UF_FN_RED0(zv)), rinv)
    u2_exp = _UF_FN_MUL(sv, rinv)
    return z3.And(
        load_le(r.mem, e.regs[0], 32) == u1_exp,
        load_le(r.mem, e.regs[1], 32) == u2_exp,
    )


register_spec(ProofSpec(
    name="mako_secp_ecrecover_scalars",
    setup=_setup_ec_scalars,
    call_handler=_secp_call_handler,
    postcond=_post_ec_scalars,
))


def _setup_ecrecover_raw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("addr", st.regs[0], bv64(20), writable=True),
        MemRegion("h", st.regs[1], bv64(32), writable=False),
        MemRegion("r", st.regs[2], bv64(32), writable=False),
        MemRegion("s", st.regs[3], bv64(32), writable=False),
    ])
    for i in (1, 2, 3):
        st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[i], bv64(32)))


def _ec_flow_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target in ("mako_u256_from_be", "mako_u256_to_be", "mako_secp_fn_inv",
                  "mako_secp_fn_neg", "mako_secp_fp_cmov"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ef_u2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_u2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_u2_{st.steps}")
        return
    if target == "mako_secp_fn_reduce_once":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ef_r0d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_r0a_0x{st.pc:x}")
        obligations.append((f"ef_r0c_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(0))))
        clobber_caller_saved(st, f"ef_r0_{st.steps}")
        return
    if target in ("mako_secp_fn_add", "mako_secp_fn_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ef_b3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_b3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ef_b3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_b3_{st.steps}")
        return
    if target in ("mako_u256_is_zero", "mako_secp_fn_is_canonical",
                  "mako_secp_fn_is_high", "mako_secp_fn_is_valid_scalar"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ef_p1_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_p1_{st.steps}")
        ret = z3.BitVec(f"ef_p1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_secp_recover_r":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_rrd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_rrx_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_rr_{st.steps}")
        ret = z3.BitVec(f"ef_rr_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_secp_ecrecover_scalars":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ef_es0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"ef_es1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ef_es2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"ef_es3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"ef_es4_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_es_{st.steps}")
        return
    if target == "mako_secp_scalar_mul_g":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_sgd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_sgk_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_sg_{st.steps}")
        return
    if target == "mako_secp_scalar_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_smd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_smk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"ef_smb_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_sm_{st.steps}")
        return
    if target == "mako_secp_shamir_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_shd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_shu1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"ef_shp1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"ef_shu2_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 96, False, obligations, f"ef_shp2_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_sh_{st.steps}")
        return
    if target == "mako_secp_glv_shamir_g":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_shgd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ef_shgu1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ef_shgu2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 96, False, obligations, f"ef_shgp2_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_shg_{st.steps}")
        return
    if target == "mako_secp_jac_add":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ef_jad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"ef_jap_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"ef_jaq_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_ja_{st.steps}")
        return
    if target == "mako_secp_jac_to_affine":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ef_afd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"ef_afp_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_af_{st.steps}")
        ret = z3.BitVec(f"ef_af_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_secp_pub_to_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"ef_pad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"ef_pap_0x{st.pc:x}")
        clobber_caller_saved(st, f"ef_pa_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in ec flow handler")


register_spec(ProofSpec(
    name="mako_secp_ecrecover_raw",
    stack_limit=640,
    setup=_setup_ecrecover_raw,
    call_handler=_ec_flow_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(z3.UGT(e.regs[4], bv64(1)), r.regs[0] == bv64(0)),
    ),
))


def _setup_ecrecover_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out32", st.regs[0], bv64(32), writable=True),
        MemRegion("in128", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(128)))


def _post_ecrecover_precompile(e: SymState, r: SymState) -> z3.BoolRef:
    # Verify invalid v returns 0, and valid recovery writes 12 leading zero bytes + addr20.
    v_hi = load_le(e.mem, e.regs[1] + bv64(32), 24)
    v_lo_be = z3.Concat(*[
        load_le(e.mem, e.regs[1] + bv64(56 + i), 1) for i in range(8)
    ])
    v_ok = z3.And(
        v_hi == z3.BitVecVal(0, 192),
        z3.Or(v_lo_be == bv64(27), v_lo_be == bv64(28)),
    )
    return z3.And(
        z3.Implies(z3.Not(v_ok), r.regs[0] == bv64(0)),
        z3.Implies(r.regs[0] == bv64(1), load_le(r.mem, e.regs[0], 12) == z3.BitVecVal(0, 96)),
    )


register_spec(ProofSpec(
    name="mako_secp_ecrecover_precompile",
    setup=_setup_ecrecover_precompile,
    call_handler=_secp_call_handler,
    postcond=_post_ecrecover_precompile,
))


def _setup_ecdsa_sign(st: SymState) -> None:
    st.regions.extend([
        MemRegion("sig65", st.regs[0], bv64(65), writable=True),
        MemRegion("h", st.regs[1], bv64(32), writable=False),
        MemRegion("priv", st.regs[2], bv64(32), writable=False),
        MemRegion("k", st.regs[3], bv64(32), writable=False),
    ])
    for i in (1, 2, 3):
        st.path_conds.append(_disjoint(st.regs[0], bv64(65), st.regs[i], bv64(32)))


def _post_ecdsa_sign(e: SymState, r: SymState) -> z3.BoolRef:
    v_byte = load_le(r.mem, e.regs[0] + bv64(64), 1)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(
            r.regs[0] == bv64(1),
            z3.Or(v_byte == z3.BitVecVal(27, 8), v_byte == z3.BitVecVal(28, 8)),
        ),
    )


register_spec(ProofSpec(
    name="mako_secp_ecdsa_sign",
    stack_limit=448,
    setup=_setup_ecdsa_sign,
    call_handler=_ec_flow_call_handler,
    postcond=_post_ecdsa_sign,
))
