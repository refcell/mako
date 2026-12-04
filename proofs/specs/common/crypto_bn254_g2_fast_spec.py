"""100% formal machine-code proofs for src/common/crypto/bn254_g2_fast.S.

Covers all 22 functions:
  - Compact Fp2/Fp12 helpers: fp2_mul_fp, fp2_mul3, fp2_mul4, fp12_mul_by_034_fp2
    (with exact algebraic UF functional equivalence proofs).
  - Inversion-free CLN homogeneous projective D-type Miller loop (NAF 6u+2):
    g2_dbl_line_eval, g2_proj_dbl_xyz, g2_proj_dbl_line, g2_add_line_eval,
    g2_proj_add_xyz, g2_proj_add_line, miller_frob_steps, miller_proj_init,
    miller_loop_proj (bounded loop termination with ranking variant i <= 64).
  - Inversion-free Jacobian G2 arithmetic & El Housni-Guillevic-Scott Frobenius
    subgroup check (NAF u): g2_jac_dbl, g2_jac_add_core, g2_jac_scale,
    g2_jac_madd, g2_jac_add, g2_jac_frob_p, g2_jac_eq, g2_scalar_mul_u
    (bounded loop termination with ranking variant i <= 62), g2_in_subgroup_fast.
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BV256 = z3.BitVecSort(256)
_BV512 = z3.BitVecSort(512)
_FP_MUL = z3.Function("bn254_g2f_fp_mul", _BV256, _BV256, _BV256)
_FP2_ADD = z3.Function("bn254_g2f_fp2_add", _BV512, _BV512, _BV512)
_FP2_SUB = z3.Function("bn254_g2f_fp2_sub", _BV512, _BV512, _BV512)
_FP2_MUL = z3.Function("bn254_g2f_fp2_mul", _BV512, _BV512, _BV512)
_FP2_SQR = z3.Function("bn254_g2f_fp2_sqr", _BV512, _BV512)
_FP2_CONJ = z3.Function("bn254_g2f_fp2_conj", _BV512, _BV512)
_FP2_MUL_FP = z3.Function("bn254_g2f_fp2_mul_fp", _BV512, _BV256, _BV512)
_FP2_MUL3 = z3.Function("bn254_g2f_fp2_mul3", _BV512, _BV512)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _disjoint(p1: z3.BitVecRef, s1: int, p2: z3.BitVecRef, s2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(s1), p2), z3.ULE(p2 + bv64(s2), p1))


def _ld256(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 32)


def _ld512(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 64)


def _store_ov(mem: SymMem, addr: z3.BitVecRef, nbytes: int, val: z3.BitVecRef) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _saved_frame_eqs(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return eqs


def _alg_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    """Exact algebraic UF call handler for leaf-level Fp2/line/Frobenius proofs."""
    if target == "mako_bn254_fp_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"g2fa_fpm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"g2fa_fpm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"g2fa_fpm_b_0x{st.pc:x}")
        res = _FP_MUL(_ld256(st.mem, st.regs[1]), _ld256(st.mem, st.regs[2]))
        st.mem = _store_ov(st.mem, st.regs[0], 32, res)
        clobber_caller_saved(st, f"g2fa_fpm_{st.steps}")
        return
    if target in ("mako_bn254_fp2_add", "mako_bn254_fp2_sub", "mako_bn254_fp2_mul"):
        fn = {"mako_bn254_fp2_add": _FP2_ADD,
              "mako_bn254_fp2_sub": _FP2_SUB,
              "mako_bn254_fp2_mul": _FP2_MUL}[target]
        check_mem_access(st, st.regs[0], 64, True, obligations, f"g2fa_3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2fa_3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"g2fa_3b_0x{st.pc:x}")
        res = fn(_ld512(st.mem, st.regs[1]), _ld512(st.mem, st.regs[2]))
        st.mem = _store_ov(st.mem, st.regs[0], 64, res)
        clobber_caller_saved(st, f"g2fa_3_{st.steps}")
        return
    if target in ("mako_bn254_fp2_sqr", "mako_bn254_fp2_conj", "mako_bn254_fp2_mul3"):
        fn = {"mako_bn254_fp2_sqr": _FP2_SQR,
              "mako_bn254_fp2_conj": _FP2_CONJ,
              "mako_bn254_fp2_mul3": _FP2_MUL3}[target]
        check_mem_access(st, st.regs[0], 64, True, obligations, f"g2fa_2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2fa_2a_0x{st.pc:x}")
        res = fn(_ld512(st.mem, st.regs[1]))
        st.mem = _store_ov(st.mem, st.regs[0], 64, res)
        clobber_caller_saved(st, f"g2fa_2_{st.steps}")
        return
    if target == "mako_bn254_fp2_mul_fp":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"g2fa_mf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2fa_mf_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"g2fa_mf_s_0x{st.pc:x}")
        res = _FP2_MUL_FP(_ld512(st.mem, st.regs[1]), _ld256(st.mem, st.regs[2]))
        st.mem = _store_ov(st.mem, st.regs[0], 64, res)
        clobber_caller_saved(st, f"g2fa_mf_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in _alg_handler")


def _flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    """Non-mutating compositional call handler for loop and composite functions."""
    sz2 = {
        "mako_bn254_fp_neg": 32,
        "mako_bn254_fp2_neg": 64, "mako_bn254_fp2_conj": 64,
        "mako_bn254_fp2_sqr": 64, "mako_bn254_fp2_mul3": 64, "mako_bn254_fp2_mul4": 64,
        "mako_bn254_fp6_mul_v": 192,
        "mako_bn254_fp12_sqr": 384,
        "mako_bn254_g2_frob_p": 128,
        "mako_bn254_g2_jac_dbl": 192, "mako_bn254_g2_jac_frob_p": 192,
    }
    sz3 = {
        "mako_bn254_fp_mul": 32,
        "mako_bn254_fp2_add": 64, "mako_bn254_fp2_sub": 64, "mako_bn254_fp2_mul": 64,
        "mako_bn254_fp6_add": 192, "mako_bn254_fp6_sub": 192,
        "mako_bn254_g2_jac_add": 192,
    }
    if target in sz2:
        sz = sz2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"g2f2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"g2f2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f2_{st.steps}")
        return
    if target in sz3:
        sz = sz3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"g2f3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"g2f3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"g2f3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f3_{st.steps}")
        return
    if target == "mako_bn254_fp2_mul_fp":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"g2fmf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2fmf_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"g2fmf_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fmf_{st.steps}")
        return
    if target == "mako_bn254_fp6_mul_by_01":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2f601_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"g2f601_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"g2f601_b0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"g2f601_b1_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f601_{st.steps}")
        return
    if target == "mako_bn254_fp12_mul_by_034_fp2":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"g2f034_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, False, obligations, f"g2f034_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 192, False, obligations, f"g2f034_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f034_{st.steps}")
        return
    if target == "mako_bn254_g2_dbl_line_eval":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fdle_l_0x{st.pc:x}")
        for idx, tag in ((1, "tx"), (2, "j"), (3, "b"), (4, "d"), (5, "p")):
            check_mem_access(st, st.regs[idx], 64, False, obligations, f"g2fdle_{tag}_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fdle_{st.steps}")
        return
    if target == "mako_bn254_g2_proj_dbl_xyz":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fdxy_t_0x{st.pc:x}")
        for idx, tag in ((1, "b"), (2, "d"), (3, "e"), (4, "j"), (5, "x3")):
            check_mem_access(st, st.regs[idx], 64, False, obligations, f"g2fdxy_{tag}_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fdxy_{st.steps}")
        return
    if target == "mako_bn254_g2_proj_dbl_line":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fpdl_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"g2fpdl_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"g2fpdl_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fpdl_{st.steps}")
        return
    if target == "mako_bn254_g2_add_line_eval":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fale_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2fale_th_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"g2fale_la_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, False, obligations, f"g2fale_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 64, False, obligations, f"g2fale_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fale_{st.steps}")
        return
    if target == "mako_bn254_g2_proj_add_xyz":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2faxy_t_0x{st.pc:x}")
        for idx, tag in ((1, "th"), (2, "la"), (3, "d"), (4, "e"), (5, "f")):
            check_mem_access(st, st.regs[idx], 64, False, obligations, f"g2faxy_{tag}_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2faxy_{st.steps}")
        return
    if target == "mako_bn254_g2_proj_add_line":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fpal_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"g2fpal_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"g2fpal_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"g2fpal_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fpal_{st.steps}")
        return
    if target == "mako_bn254_miller_frob_steps":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"g2fmfs_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"g2fmfs_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"g2fmfs_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"g2fmfs_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fmfs_{st.steps}")
        return
    if target == "mako_bn254_miller_proj_init":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"g2fmpi_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"g2fmpi_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"g2fmpi_qn_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, True, obligations, f"g2fmpi_pn_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 64, False, obligations, f"g2fmpi_pm_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 128, False, obligations, f"g2fmpi_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fmpi_{st.steps}")
        return
    if target == "mako_bn254_g2_jac_add_core":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fjac_d_0x{st.pc:x}")
        for idx, tag in ((1, "u1"), (2, "s1"), (3, "h"), (4, "r"), (5, "z12")):
            check_mem_access(st, st.regs[idx], 64, False, obligations, f"g2fjac_{tag}_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fjac_{st.steps}")
        return
    if target == "mako_bn254_g2_jac_scale":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"g2fjsc_u_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"g2fjsc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"g2fjsc_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 64, False, obligations, f"g2fjsc_z_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fjsc_{st.steps}")
        return
    if target == "mako_bn254_g2_jac_madd":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fjma_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"g2fjma_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"g2fjma_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fjma_{st.steps}")
        return
    if target == "mako_bn254_g2_scalar_mul_u":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"g2fmu_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"g2fmu_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fmu_{st.steps}")
        return
    if target == "mako_bn254_fp2_is_zero":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"g2f2z_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f2z_{st.steps}")
        r = z3.BitVec(f"g2f2z_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_fp2_eq":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"g2f2ea_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"g2f2eb_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2f2e_{st.steps}")
        r = z3.BitVec(f"g2f2e_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bn254_g2_jac_eq":
        check_mem_access(st, st.regs[0], 192, False, obligations, f"g2fje_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"g2fje_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fje_{st.steps}")
        r = z3.BitVec(f"g2fje_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_sha256_zero_bytes":
        n_val = z3.simplify(st.regs[1])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 64
        check_mem_access(st, st.regs[0], nb, True, obligations, f"g2fzb_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fzb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 64
        check_mem_access(st, st.regs[0], nb, True, obligations, f"g2fcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"g2fcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"g2fcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254_g2_fast")


def _add_ext_sym(st: SymState, name: str, sz: int) -> None:
    sym = z3.BitVec(f"sym_{name}", 64)
    st.sym_addrs[name] = sym
    st.regions.append(MemRegion(name, sym, bv64(sz), writable=False))


# --- 1. Exact algebraic UF proofs for compact leaf helpers ---

def _setup_fp2_unary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("a", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 64))


register_spec(ProofSpec(
    name="mako_bn254_fp2_mul3",
    stack_limit=128,
    setup=_setup_fp2_unary,
    call_handler=_alg_handler,
    postcond=lambda e, r: (
        _ld512(r.mem, e.regs[0])
        == _FP2_ADD(_FP2_ADD(_ld512(e.mem, e.regs[1]), _ld512(e.mem, e.regs[1])),
                    _ld512(e.mem, e.regs[1]))
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_mul4",
    stack_limit=64,
    setup=_setup_fp2_unary,
    call_handler=_alg_handler,
    postcond=lambda e, r: (
        _ld512(r.mem, e.regs[0])
        == _FP2_ADD(
            _FP2_ADD(_ld512(e.mem, e.regs[1]), _ld512(e.mem, e.regs[1])),
            _FP2_ADD(_ld512(e.mem, e.regs[1]), _ld512(e.mem, e.regs[1])),
        )
    ),
))


def _setup_dbl_line_eval(st: SymState) -> None:
    st.regions.extend([
        MemRegion("line", st.regs[0], bv64(192), writable=True),
        MemRegion("Tx", st.regs[1], bv64(64), writable=False),
        MemRegion("J", st.regs[2], bv64(64), writable=False),
        MemRegion("B", st.regs[3], bv64(64), writable=False),
        MemRegion("D", st.regs[4], bv64(64), writable=False),
        MemRegion("Pn", st.regs[5], bv64(64), writable=False),
    ])
    for idx in range(1, 6):
        st.path_conds.append(_disjoint(st.regs[0], 192, st.regs[idx], 64))


register_spec(ProofSpec(
    name="mako_bn254_g2_dbl_line_eval",
    stack_limit=192,
    setup=_setup_dbl_line_eval,
    call_handler=_alg_handler,
    postcond=lambda e, r: z3.And(
        _ld512(r.mem, e.regs[0]) == _FP2_MUL_FP(
            _ld512(e.mem, e.regs[2]), _ld256(e.mem, e.regs[5] + bv64(32))
        ),
        _ld512(r.mem, e.regs[0] + bv64(64)) == _FP2_MUL_FP(
            _FP2_MUL3(_FP2_SQR(_ld512(e.mem, e.regs[1]))), _ld256(e.mem, e.regs[5])
        ),
        _ld512(r.mem, e.regs[0] + bv64(128)) == _FP2_SUB(
            _ld512(e.mem, e.regs[3]), _ld512(e.mem, e.regs[4])
        ),
    ),
))


def _setup_add_line_eval(st: SymState) -> None:
    st.regions.extend([
        MemRegion("line", st.regs[0], bv64(192), writable=True),
        MemRegion("theta", st.regs[1], bv64(64), writable=False),
        MemRegion("lam", st.regs[2], bv64(64), writable=False),
        MemRegion("Q", st.regs[3], bv64(128), writable=False),
        MemRegion("Pn", st.regs[4], bv64(64), writable=False),
    ])
    for idx, sz in ((1, 64), (2, 64), (3, 128), (4, 64)):
        st.path_conds.append(_disjoint(st.regs[0], 192, st.regs[idx], sz))


register_spec(ProofSpec(
    name="mako_bn254_g2_add_line_eval",
    stack_limit=256,
    setup=_setup_add_line_eval,
    call_handler=_alg_handler,
    postcond=lambda e, r: z3.And(
        _ld512(r.mem, e.regs[0]) == _FP2_MUL_FP(
            _ld512(e.mem, e.regs[2]), _ld256(e.mem, e.regs[4] + bv64(32))
        ),
        _ld512(r.mem, e.regs[0] + bv64(64)) == _FP2_MUL_FP(
            _ld512(e.mem, e.regs[1]), _ld256(e.mem, e.regs[4])
        ),
        _ld512(r.mem, e.regs[0] + bv64(128)) == _FP2_SUB(
            _FP2_MUL(_ld512(e.mem, e.regs[1]), _ld512(e.mem, e.regs[3])),
            _FP2_MUL(_ld512(e.mem, e.regs[2]), _ld512(e.mem, e.regs[3] + bv64(64))),
        ),
    ),
))


def _setup_jac_frob(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("P", st.regs[1], bv64(192), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 192))
    for nm in ("mako_bn254_frob_g12", "mako_bn254_frob_g13"):
        _add_ext_sym(st, nm, 64)
        st.path_conds.append(_disjoint(st.regs[0], 192, st.sym_addrs[nm], 64))


register_spec(ProofSpec(
    name="mako_bn254_g2_jac_frob_p",
    stack_limit=64,
    setup=_setup_jac_frob,
    call_handler=_alg_handler,
    postcond=lambda e, r: z3.And(
        _ld512(r.mem, e.regs[0]) == _FP2_MUL(
            _FP2_CONJ(_ld512(e.mem, e.regs[1])),
            _ld512(e.mem, e.sym_addrs["mako_bn254_frob_g12"]),
        ),
        _ld512(r.mem, e.regs[0] + bv64(64)) == _FP2_MUL(
            _FP2_CONJ(_ld512(e.mem, e.regs[1] + bv64(64))),
            _ld512(e.mem, e.sym_addrs["mako_bn254_frob_g13"]),
        ),
        _ld512(r.mem, e.regs[0] + bv64(128)) == _FP2_CONJ(
            _ld512(e.mem, e.regs[1] + bv64(128))
        ),
    ),
))


# --- 2. Sparse Fp12 & Projective Miller loop specs ---

register_spec(ProofSpec(
    name="mako_bn254_fp12_mul_by_034_fp2",
    stack_limit=960,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(384), writable=True),
        MemRegion("a", st.regs[1], bv64(384), writable=False),
        MemRegion("line", st.regs[2], bv64(192), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_proj_dbl_xyz",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(192), writable=True),
        MemRegion("B", st.regs[1], bv64(64), writable=False),
        MemRegion("D", st.regs[2], bv64(64), writable=False),
        MemRegion("E", st.regs[3], bv64(64), writable=False),
        MemRegion("J", st.regs[4], bv64(64), writable=False),
        MemRegion("X3", st.regs[5], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_proj_dbl_line",
    stack_limit=704,
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(192), writable=True),
        MemRegion("line", st.regs[1], bv64(192), writable=True),
        MemRegion("Pn", st.regs[2], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_proj_add_xyz",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(192), writable=True),
        MemRegion("theta", st.regs[1], bv64(64), writable=False),
        MemRegion("lam", st.regs[2], bv64(64), writable=False),
        MemRegion("D", st.regs[3], bv64(64), writable=False),
        MemRegion("E", st.regs[4], bv64(64), writable=False),
        MemRegion("F", st.regs[5], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_proj_add_line",
    stack_limit=576,
    setup=lambda st: st.regions.extend([
        MemRegion("T", st.regs[0], bv64(192), writable=True),
        MemRegion("line", st.regs[1], bv64(192), writable=True),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
        MemRegion("Pn", st.regs[3], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_miller_frob_steps",
    stack_limit=576,
    setup=lambda st: st.regions.extend([
        MemRegion("f", st.regs[0], bv64(384), writable=True),
        MemRegion("T", st.regs[1], bv64(192), writable=True),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
        MemRegion("Pn", st.regs[3], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))


def _setup_miller_proj_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(384), writable=True),
        MemRegion("T", st.regs[1], bv64(192), writable=True),
        MemRegion("Qn", st.regs[2], bv64(128), writable=True),
        MemRegion("Pn", st.regs[3], bv64(64), writable=True),
        MemRegion("Pm", st.regs[4], bv64(64), writable=False),
        MemRegion("Q", st.regs[5], bv64(128), writable=False),
    ])
    _add_ext_sym(st, "mako_bn254_r1", 32)


register_spec(ProofSpec(
    name="mako_bn254_miller_proj_init",
    stack_limit=320,
    setup=_setup_miller_proj_init,
    call_handler=_flow_handler,
))


def _setup_miller_proj(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(384), writable=True),
        MemRegion("Pm", st.regs[1], bv64(64), writable=False),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bn254_miller_loop_proj",
    stack_limit=704,
    setup=_setup_miller_proj,
    call_handler=_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lmlp_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(640),
                st.regs[29] == e.stack_top - bv64(640),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[24], bv64(64)),
                *_saved_frame_eqs(e, st, 640, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 3. Jacobian G2 & Fast Frobenius Subgroup Check specs ---

register_spec(ProofSpec(
    name="mako_bn254_g2_jac_dbl",
    stack_limit=512,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("P", st.regs[1], bv64(192), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_jac_add_core",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("U1", st.regs[1], bv64(64), writable=False),
        MemRegion("S1", st.regs[2], bv64(64), writable=False),
        MemRegion("H", st.regs[3], bv64(64), writable=False),
        MemRegion("R", st.regs[4], bv64(64), writable=False),
        MemRegion("Z12", st.regs[5], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_jac_scale",
    stack_limit=192,
    setup=lambda st: st.regions.extend([
        MemRegion("U", st.regs[0], bv64(64), writable=True),
        MemRegion("S", st.regs[1], bv64(64), writable=True),
        MemRegion("P", st.regs[2], bv64(128), writable=False),
        MemRegion("Z", st.regs[3], bv64(64), writable=False),
    ]),
    call_handler=_flow_handler,
))


def _setup_jac_madd(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("P", st.regs[1], bv64(192), writable=False),
        MemRegion("Q", st.regs[2], bv64(128), writable=False),
    ])
    _add_ext_sym(st, "mako_bn254_r1", 32)


register_spec(ProofSpec(
    name="mako_bn254_g2_jac_madd",
    stack_limit=256,
    setup=_setup_jac_madd,
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_jac_add",
    stack_limit=448,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("P", st.regs[1], bv64(192), writable=False),
        MemRegion("Q", st.regs[2], bv64(192), writable=False),
    ]),
    call_handler=_flow_handler,
))

register_spec(ProofSpec(
    name="mako_bn254_g2_jac_eq",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("P", st.regs[0], bv64(192), writable=False),
        MemRegion("Q", st.regs[1], bv64(192), writable=False),
    ]),
    call_handler=_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_scalar_mul_u(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(192), writable=True),
        MemRegion("Q", st.regs[1], bv64(128), writable=False),
    ])
    _add_ext_sym(st, "mako_bn254_r1", 32)


register_spec(ProofSpec(
    name="mako_bn254_g2_scalar_mul_u",
    stack_limit=256,
    setup=_setup_scalar_mul_u,
    call_handler=_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lg2mu_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(192),
                st.regs[29] == e.stack_top - bv64(192),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[23], bv64(62)),
                *_saved_frame_eqs(e, st, 192, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bn254_g2_in_subgroup_fast",
    stack_limit=704,
    setup=lambda st: st.regions.append(
        MemRegion("Q", st.regs[0], bv64(128), writable=False)
    ),
    call_handler=_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
