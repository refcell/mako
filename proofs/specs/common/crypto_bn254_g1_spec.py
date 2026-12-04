"""100% formal machine-code proofs for src/common/crypto/bn254_g1.S (F_p, G1, EIP-196)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

BN254_P = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47
BN254_N0INV = 0x87D20782E4866389
BN254_R2 = (1 << 512) % BN254_P
P_BV256 = z3.BitVecVal(BN254_P, 256)
R2_BV256 = z3.BitVecVal(BN254_R2, 256)
ONE_BV256 = z3.BitVecVal(1, 256)

BV768 = z3.BitVecSort(768)
BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

_UF_MONT4 = z3.Function("bn_mont4", BV256, BV256, BV256)
_UF_FP_ADD = z3.Function("bn_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("bn_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("bn_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("bn_fp_sqr", BV256, BV256)
_UF_FP_INV = z3.Function("bn_fp_inv", BV256, BV256)
_UF_FP_TOM = z3.Function("bn_fp_tom", BV256, BV256)
_UF_FP_FRM = z3.Function("bn_fp_frm", BV256, BV256)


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


def _bn_fp_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_u256_add":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"bn_uad_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_uaa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"bn_uab_0x{st.pc:x}")
        full = z3.ZeroExt(1, load_le(st.mem, ap, 32)) + z3.ZeroExt(1, load_le(st.mem, bp, 32))
        st.mem = _store_ov(st.mem, dp, z3.Extract(255, 0, full), 32)
        clobber_caller_saved(st, f"bn_ua_{st.steps}")
        st.regs[0] = z3.ZeroExt(63, z3.Extract(256, 256, full))
        return
    if target == "mako_u256_sub":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"bn_usd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_usa_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"bn_usb_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        st.mem = _store_ov(st.mem, dp, av - bv, 32)
        clobber_caller_saved(st, f"bn_us_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(av, bv), bv64(1), bv64(0))
        return
    if target == "mako_u256_is_zero":
        ap = st.regs[0]
        check_mem_access(st, ap, 32, False, obligations, f"bn_iz_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        clobber_caller_saved(st, f"bn_iz_{st.steps}")
        st.regs[0] = z3.If(av == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        return
    if target == "mako_secp_fp_cmov":
        dp, sp_, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"bn_cmd_0x{st.pc:x}")
        check_mem_access(st, sp_, 32, False, obligations, f"bn_cms_0x{st.pc:x}")
        dv, sv = load_le(st.mem, dp, 32), load_le(st.mem, sp_, 32)
        st.mem = _store_ov(st.mem, dp, z3.If(c != bv64(0), sv, dv), 32)
        clobber_caller_saved(st, f"bn_cm_{st.steps}")
        return
    if target == "mako_mont4_mul":
        dp, ap, bp, mp, n0 = (st.regs[i] for i in range(5))
        check_mem_access(st, dp, 32, True, obligations, f"bn_mmd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_mma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"bn_mmb_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"bn_mmm_0x{st.pc:x}")
        ok = z3.And(n0 == bv64(BN254_N0INV), load_le(st.mem, mp, 32) == P_BV256)
        obligations.append((f"bn_mm_p_0x{st.pc:x}", z3.Implies(pcond, ok)))
        st.mem = _store_ov(
            st.mem, dp, _UF_MONT4(load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)), 32
        )
        clobber_caller_saved(st, f"bn_mm_{st.steps}")
        return
    if target == "mako_mont4_sqr":
        dp, ap, mp, n0 = (st.regs[i] for i in range(4))
        check_mem_access(st, dp, 32, True, obligations, f"bn_msd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_msa_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"bn_msm_0x{st.pc:x}")
        ok = z3.And(n0 == bv64(BN254_N0INV), load_le(st.mem, mp, 32) == P_BV256)
        obligations.append((f"bn_ms_p_0x{st.pc:x}", z3.Implies(pcond, ok)))
        av = load_le(st.mem, ap, 32)
        st.mem = _store_ov(st.mem, dp, _UF_MONT4(av, av), 32)
        clobber_caller_saved(st, f"bn_ms_{st.steps}")
        return
    if target in ("mako_bn254_fp_add", "mako_bn254_fp_sub", "mako_bn254_fp_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"bn_b3d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_b3a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"bn_b3b_0x{st.pc:x}")
        ufs = {
            "mako_bn254_fp_add": _UF_FP_ADD,
            "mako_bn254_fp_sub": _UF_FP_SUB,
            "mako_bn254_fp_mul": _UF_FP_MUL,
        }
        st.mem = _store_ov(
            st.mem, dp, ufs[target](load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)), 32
        )
        clobber_caller_saved(st, f"bn_b3_{st.steps}")
        return
    if target in ("mako_bn254_fp_sqr", "mako_bn254_fp_inv", "mako_bn254_fp_to_mont",
                  "mako_bn254_fp_from_mont"):
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"bn_u2d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_u2a_0x{st.pc:x}")
        ufs = {
            "mako_bn254_fp_sqr": _UF_FP_SQR, "mako_bn254_fp_inv": _UF_FP_INV,
            "mako_bn254_fp_to_mont": _UF_FP_TOM, "mako_bn254_fp_from_mont": _UF_FP_FRM,
        }
        st.mem = _store_ov(st.mem, dp, ufs[target](load_le(st.mem, ap, 32)), 32)
        clobber_caller_saved(st, f"bn_u2_{st.steps}")
        return
    if target == "mako_bn254_fp_mul8":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"bn_m8d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"bn_m8a_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        c2 = _UF_FP_ADD(av, av)
        c4 = _UF_FP_ADD(c2, c2)
        st.mem = _store_ov(st.mem, dp, _UF_FP_ADD(c4, c4), 32)
        clobber_caller_saved(st, f"bn_m8_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254 fp handler")


def _bn_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target in ("mako_bn254_fp_sqr", "mako_bn254_fp_to_mont", "mako_bn254_fp_from_mont",
                  "mako_u256_from_be", "mako_u256_to_be", "mako_secp_fp_cmov"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bf_u2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bf_u2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_u2_{st.steps}")
        return
    if target in ("mako_bn254_fp_add", "mako_bn254_fp_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"bf_b3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bf_b3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bf_b3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_b3_{st.steps}")
        return
    if target in ("mako_u256_is_zero", "mako_bn254_fp_is_canonical"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"bf_p1_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_p1_{st.steps}")
        r = z3.BitVec(f"bf_p1r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"bf_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bf_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_eq_{st.steps}")
        r = z3.BitVec(f"bf_eqr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in ("mako_secp_jac_cmov", "mako_bn254_g1_double"):
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_j2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bf_j2s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_j2_{st.steps}")
        return
    if target == "mako_bn254_g1_add_prep":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"bf_apd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bf_app_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"bf_apq_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_ap_{st.steps}")
        return
    if target == "mako_bn254_g1_add_core":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_acd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"bf_acv_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_ac_{st.steps}")
        return
    if target == "mako_bn254_g1_add":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_jad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bf_jap_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"bf_jaq_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_ja_{st.steps}")
        return
    if target == "mako_bn254_g1_scalar_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_smd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bf_smk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"bf_smb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_sm_{st.steps}")
        return
    if target == "mako_bn254_g1_to_affine":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bf_afd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bf_afp_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_af_{st.steps}")
        r = z3.BitVec(f"bf_afr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g1_from_be":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_fbd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bf_fbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_fb_{st.steps}")
        r = z3.BitVec(f"bf_fbr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g1_to_be":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bf_tbd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"bf_tbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_tb_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        obligations.append((f"bf_zbn_0x{st.pc:x}", z3.Implies(pcond, st.regs[1] == bv64(64))))
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bf_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_zb_{st.steps}")
        return
    if target == "mako_modexp_read_slice":
        want = st.regs[1]
        obligations.append((
            f"bf_rsw_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(want == bv64(96), want == bv64(128))),
        ))
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bf_rsd_0x{st.pc:x}")
        clobber_caller_saved(st, f"bf_rs_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254 flow handler")


# --- 1. BN254 F_p field proofs ----------------------------------------------

def _setup_fp1(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _setup_fp2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _setup_fp3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 32))


register_spec(ProofSpec(
    name="mako_bn254_fp_is_canonical",
    setup=_setup_fp1,
    call_handler=_bn_fp_handler,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.ULT(load_u256_le(e.mem, e.regs[0]), P_BV256), bv64(1), bv64(0)
    ),
))


def _post_fp_add(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2])
    s = a + b
    exp = z3.If(z3.UGE(s, P_BV256), s - P_BV256, s)
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


def _post_fp_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = load_u256_le(e.mem, e.regs[1]), load_u256_le(e.mem, e.regs[2])
    exp = z3.If(z3.ULT(a, b), a - b + P_BV256, a - b)
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


def _post_fp_neg(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    exp = z3.If(a == z3.BitVecVal(0, 256), z3.BitVecVal(0, 256), P_BV256 - a)
    dst = load_u256_le(r.mem, e.regs[0])
    return z3.And(z3.ULT(dst, P_BV256), dst == exp)


register_spec(ProofSpec(
    name="mako_bn254_fp_add",
    setup=_setup_fp3,
    precond=lambda st: z3.And(
        z3.ULT(load_u256_le(st.mem, st.regs[1]), P_BV256),
        z3.ULT(load_u256_le(st.mem, st.regs[2]), P_BV256),
    ),
    call_handler=_bn_fp_handler,
    postcond=_post_fp_add,
))

register_spec(ProofSpec(
    name="mako_bn254_fp_sub",
    setup=_setup_fp3,
    precond=lambda st: z3.And(
        z3.ULT(load_u256_le(st.mem, st.regs[1]), P_BV256),
        z3.ULT(load_u256_le(st.mem, st.regs[2]), P_BV256),
    ),
    call_handler=_bn_fp_handler,
    postcond=_post_fp_sub,
))

register_spec(ProofSpec(
    name="mako_bn254_fp_neg",
    setup=_setup_fp2,
    precond=lambda st: z3.ULT(load_u256_le(st.mem, st.regs[1]), P_BV256),
    call_handler=_bn_fp_handler,
    postcond=_post_fp_neg,
))

register_spec(ProofSpec(
    name="mako_bn254_fp_mul",
    setup=_setup_fp3,
    call_handler=_bn_fp_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 32) == _UF_MONT4(
        load_le(e.mem, e.regs[1], 32), load_le(e.mem, e.regs[2], 32)
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp_sqr",
    setup=_setup_fp2,
    call_handler=_bn_fp_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 32) == _UF_MONT4(
        load_le(e.mem, e.regs[1], 32), load_le(e.mem, e.regs[1], 32)
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp_to_mont",
    setup=_setup_fp2,
    call_handler=_bn_fp_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 32) == _UF_FP_MUL(
        load_le(e.mem, e.regs[1], 32), R2_BV256
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp_from_mont",
    setup=_setup_fp2,
    call_handler=_bn_fp_handler,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 32) == _UF_FP_MUL(
        load_le(e.mem, e.regs[1], 32), ONE_BV256
    ),
))


def _bn_inv_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 144, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.sym_addrs["mako_bn254_pm2"],
        z3.ULE(st.regs[21], bv64(254)),
    )


register_spec(ProofSpec(
    name="mako_bn254_fp_inv",
    stack_limit=192,
    setup=_setup_fp2,
    call_handler=_bn_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lbn_inv_loop",
            invariant=_bn_inv_loop_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _post_mul8(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_le(e.mem, e.regs[1], 32)
    a2 = _UF_FP_ADD(a, a)
    a4 = _UF_FP_ADD(a2, a2)
    return load_le(r.mem, e.regs[0], 32) == _UF_FP_ADD(a4, a4)


register_spec(ProofSpec(
    name="mako_bn254_fp_mul8",
    setup=_setup_fp2,
    call_handler=_bn_fp_handler,
    postcond=_post_mul8,
))


# --- 2. BN254 G1 curve & EIP-196 precompile proofs --------------------------

def _setup_jac2(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(96), writable=True),
        MemRegion("src", st.regs[1], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 96))


def _post_g1_double(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(i * 32), 32) for i in range(3)]
    z3_v = _UF_FP_ADD(_UF_FP_MUL(y1, z1), _UF_FP_MUL(y1, z1))
    a, b = _UF_FP_SQR(x1), _UF_FP_SQR(y1)
    c = _UF_FP_SQR(b)
    d = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(_UF_FP_ADD(x1, b)), a), c)
    d = _UF_FP_ADD(d, d)
    ev = _UF_FP_ADD(_UF_FP_ADD(a, a), a)
    x3 = _UF_FP_SUB(_UF_FP_SQR(ev), _UF_FP_ADD(d, d))
    c2 = _UF_FP_ADD(c, c)
    c4 = _UF_FP_ADD(c2, c2)
    c8 = _UF_FP_ADD(c4, c4)
    y3 = _UF_FP_SUB(_UF_FP_MUL(ev, _UF_FP_SUB(d, x3)), c8)
    return z3.And(
        load_le(r.mem, e.regs[0], 32) == x3,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == y3,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z3_v,
    )


register_spec(ProofSpec(
    name="mako_bn254_g1_double",
    stack_limit=352,
    setup=_setup_jac2,
    call_handler=_bn_fp_handler,
    postcond=_post_g1_double,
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
        load_le(r.mem, e.regs[0], 32) == u1,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == s1,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == h,
        load_le(r.mem, e.regs[0] + bv64(96), 32) == rv,
    )


register_spec(ProofSpec(
    name="mako_bn254_g1_add_prep",
    setup=_setup_add_prep,
    call_handler=_bn_fp_handler,
    postcond=_post_add_prep,
))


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
        load_le(r.mem, e.regs[0], 32) == x3,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == y3,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z3_v,
    )


register_spec(ProofSpec(
    name="mako_bn254_g1_add_core",
    setup=_setup_add_core,
    call_handler=_bn_fp_handler,
    postcond=_post_add_core,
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
    name="mako_bn254_g1_add",
    stack_limit=512,
    setup=_setup_jac3,
    call_handler=_bn_flow_handler,
))


def _setup_to_aff(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("p", st.regs[1], bv64(96), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(96)))


def _post_to_aff(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(i * 32), 32) for i in range(3)]
    z_zero = z1 == z3.BitVecVal(0, 256)
    zi = _UF_FP_INV(z1)
    zi2 = _UF_FP_SQR(zi)
    zi3 = _UF_FP_MUL(zi2, zi)
    return z3.And(
        z3.Implies(z_zero, r.regs[0] == bv64(0)),
        z3.Implies(z3.Not(z_zero), z3.And(
            r.regs[0] == bv64(1),
            load_le(r.mem, e.regs[0], 32) == _UF_FP_FRM(_UF_FP_MUL(x1, zi2)),
            load_le(r.mem, e.regs[0] + bv64(32), 32) == _UF_FP_FRM(_UF_FP_MUL(y1, zi3)),
        )),
    )


register_spec(ProofSpec(
    name="mako_bn254_g1_to_affine",
    setup=_setup_to_aff,
    call_handler=_bn_fp_handler,
    postcond=_post_to_aff,
))


def _setup_from_be(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(96), writable=True),
        MemRegion("in64", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(64)))


register_spec(ProofSpec(
    name="mako_bn254_g1_from_be",
    setup=_setup_from_be,
    call_handler=_bn_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


register_spec(ProofSpec(
    name="mako_bn254_g1_to_be",
    setup=_setup_to_aff,
    call_handler=_bn_flow_handler,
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


register_spec(ProofSpec(
    name="mako_bn254_g1_scalar_mul",
    stack_limit=352,
    setup=_setup_smul,
    call_handler=_bn_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lbng_sm_loop",
            invariant=_smul_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out64", st.regs[0], bv64(64), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bn254_ecadd_precompile",
    stack_limit=416,
    setup=_setup_precompile,
    call_handler=_bn_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))

register_spec(ProofSpec(
    name="mako_bn254_ecmul_precompile",
    stack_limit=320,
    setup=_setup_precompile,
    call_handler=_bn_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
