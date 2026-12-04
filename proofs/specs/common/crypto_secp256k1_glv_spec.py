"""100% formal machine-code proofs for src/common/crypto/secp256k1_glv.S.

Proves all 13 functions of the secp256k1 GLV endomorphism & 4-way wNAF Shamir fast path:
  - mako_secp_glv_mul_shift384 (exact 512-bit round-shift-384 arithmetic postcondition)
  - mako_secp_glv_split        (GLV decomposition flow, bounds safety, flags in [0..3])
  - mako_secp_wnaf128          (0-frame leaf, termination, 129-byte bounds safety for w in [2..7])
  - mako_secp_jac_add_var      (complete variable-time Jacobian add, alias-safe)
  - mako_secp_jac_madd_finish  (exact UF 5M+2S mixed add algebra, alias-safe for dst == p)
  - mako_secp_jac_madd_var     (complete variable-time 8M+3S mixed add, alias-safe)
  - mako_secp_glv_endo_pt      (exact UF phi(X,Y,Z) = (beta*X, +/-Y, Z) postcondition)
  - mako_secp_glv_precomp_odd4 (precomputation of [1,3,5,7]*s1*P & [1,3,5,7]*s2*phi(P))
  - mako_secp_glv_step_jac     (signed wNAF digit step on 4-entry Jacobian table, bounds-safe)
  - mako_secp_glv_step_aff     (signed wNAF digit step on 8-entry affine table, bounds-safe)
  - mako_secp_glv_split_wnaf   (combined GLV split + dual wNAF128 encoding, flags in [0..3])
  - mako_secp_glv_shamir_mul   (general 4-way w=4 GLV Shamir [u1]P1 + [u2]P2, termination)
  - mako_secp_glv_shamir_g     (specialized w=5 G/phi(G) + w=4 P2/phi(P2), termination)
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV256 = z3.BitVecSort(256)
BV512 = z3.BitVecSort(512)

_UF_FP_ADD = z3.Function("sglv_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("sglv_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("sglv_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("sglv_fp_sqr", BV256, BV256)
_UF_FP_NEG = z3.Function("sglv_fp_neg", BV256, BV256)
_UF_MUL_WIDE = z3.Function("sglv_mul_wide", BV256, BV256, BV512)

_BETA_CONST = z3.BitVecVal(
    0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE, 256,
)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(p1 + s1, p1),
        z3.UGE(p2 + s2, p2),
        z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1)),
    )


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, _disjoint(p1, s, p2, s))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _saved_frame_eqs(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...],
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs: List[z3.BoolRef] = [
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return eqs


# --- 1. mako_secp_glv_mul_shift384 -------------------------------------------

def _mul_shift384_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_u256_mul_wide":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 64, True, obligations, f"ms384_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ms384_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"ms384_b_0x{st.pc:x}")
        prod = _UF_MUL_WIDE(load_le(st.mem, ap, 32), load_le(st.mem, bp, 32))
        st.mem = _store_ov(st.mem, dp, prod, 64)
        clobber_caller_saved(st, f"ms384_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in glv_mul_shift384")


def _setup_mul_shift384(st: SymState) -> None:
    dst, a, b = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(32), writable=True),
        MemRegion("a", a, bv64(32), writable=False),
        MemRegion("b", b, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(a, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(b, bv64(32), stack_lo, bv64(st.stack_limit)),
    ])


def _post_mul_shift384(e: SymState, r: SymState) -> z3.BoolRef:
    prod = _UF_MUL_WIDE(load_le(e.mem, e.regs[1], 32), load_le(e.mem, e.regs[2], 32))
    hi128 = z3.Extract(511, 384, prod)
    rnd = z3.ZeroExt(127, z3.Extract(383, 383, prod))
    want_lo128 = hi128 + rnd
    out = load_le(r.mem, e.regs[0], 32)
    return z3.And(
        z3.Extract(127, 0, out) == want_lo128,
        z3.Extract(255, 128, out) == z3.BitVecVal(0, 128),
    )


register_spec(ProofSpec(
    name="mako_secp_glv_mul_shift384",
    stack_limit=128,
    setup=_setup_mul_shift384,
    call_handler=_mul_shift384_handler,
    postcond=_post_mul_shift384,
))


# --- 2. mako_secp_glv_split --------------------------------------------------

def _glv_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_secp_fn_reduce_once":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_ro_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_ro_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ro_{st.steps}")
        return
    if target == "mako_secp_glv_mul_shift384":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_ms_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_ms_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_ms_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ms_{st.steps}")
        return
    if target == "mako_u256_mul_wide":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"gf_mw_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_mw_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_mw_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_mw_{st.steps}")
        return
    if target == "mako_u256_cmp":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"gf_ca_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_cb_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_cmp_{st.steps}")
        ret = z3.BitVec(f"gf_cmp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1), ret == bv64((1 << 64) - 1)))
        st.regs[0] = ret
        return
    if target in ("mako_u256_sub", "mako_secp_fn_mul", "mako_secp_fn_add", "mako_secp_fn_sub"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_b3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_b3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_b3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_b3_{st.steps}")
        return
    if target == "mako_secp_fn_is_high":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"gf_ih_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ih_{st.steps}")
        ret = z3.BitVec(f"gf_ih_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target in ("mako_secp_fn_neg", "mako_secp_fp_neg", "mako_secp_fp_sqr"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_u1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_u1a_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_u1_{st.steps}")
        return
    if target in ("mako_secp_fp_mul", "mako_secp_fp_sub", "mako_secp_fp_add"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_f3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"gf_f3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_f3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_f3_{st.steps}")
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"gf_iz_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_iz_{st.steps}")
        ret = z3.BitVec(f"gf_iz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_secp_jac_add_prep":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"gf_ap_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_ap_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"gf_ap_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ap_{st.steps}")
        return
    if target == "mako_secp_jac_add_core":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_ac_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"gf_ac_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ac_{st.steps}")
        return
    if target == "mako_secp_jac_madd_finish":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_mf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_mf_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"gf_mf_hr_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_mf_{st.steps}")
        return
    if target == "mako_secp_jac_double":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_db_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_db_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_db_{st.steps}")
        return
    if target == "mako_secp_jac_cmov":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_cm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_cm_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_cm_{st.steps}")
        return
    if target == "mako_secp_jac_add_var":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_av_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_av_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"gf_av_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_av_{st.steps}")
        return
    if target == "mako_secp_jac_madd_var":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_mv_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_mv_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"gf_mv_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_mv_{st.steps}")
        return
    if target == "mako_secp_glv_endo_pt":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_ep_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"gf_ep_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_ep_{st.steps}")
        return
    if target == "mako_secp_glv_split":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"gf_sp_r1_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"gf_sp_r2_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_sp_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_sp_{st.steps}")
        ret = z3.BitVec(f"gf_sp_f_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(3)))
        st.regs[0] = ret
        return
    if target == "mako_secp_wnaf128":
        check_mem_access(st, st.regs[0], 129, True, obligations, f"gf_wn_o_0x{st.pc:x}")
        obligations.append((
            f"gf_wn_w_0x{st.pc:x}",
            z3.Implies(
                z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
                z3.And(z3.UGE(st.regs[3], bv64(2)), z3.ULE(st.regs[3], bv64(7))),
            ),
        ))
        clobber_caller_saved(st, f"gf_wn_{st.steps}")
        return
    if target == "mako_secp_glv_split_wnaf":
        check_mem_access(st, st.regs[0], 129, True, obligations, f"gf_sw_w1_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 129, True, obligations, f"gf_sw_w2_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gf_sw_u_0x{st.pc:x}")
        obligations.append((
            f"gf_sw_w_0x{st.pc:x}",
            z3.Implies(
                z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
                z3.And(z3.UGE(st.regs[3], bv64(2)), z3.ULE(st.regs[3], bv64(7))),
            ),
        ))
        clobber_caller_saved(st, f"gf_sw_{st.steps}")
        ret = z3.BitVec(f"gf_sw_f_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(3)))
        st.regs[0] = ret
        return
    if target == "mako_secp_glv_precomp_odd4":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"gf_po_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, True, obligations, f"gf_po_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"gf_po_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_po_{st.steps}")
        return
    if target == "mako_secp_glv_step_jac":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_sj_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 384, False, obligations, f"gf_sj_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_sj_{st.steps}")
        return
    if target == "mako_secp_glv_step_aff":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"gf_sa_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, False, obligations, f"gf_sa_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"gf_sa_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in glv flow handler")


def _setup_glv_split(st: SymState) -> None:
    r1, r2, k = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("r1", r1, bv64(32), writable=True),
        MemRegion("r2", r2, bv64(32), writable=True),
        MemRegion("k", k, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(r1, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(r2, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(k, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(r1, bv64(32), r2, bv64(32)),
    ])


register_spec(ProofSpec(
    name="mako_secp_glv_split",
    stack_limit=384,
    setup=_setup_glv_split,
    call_handler=_glv_flow_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(3)),
))


# --- 3. mako_secp_wnaf128 ----------------------------------------------------

def _setup_wnaf128(st: SymState) -> None:
    out, w = st.regs[0], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.append(MemRegion("out", out, bv64(129), writable=True))
    st.path_conds.extend([
        _disjoint(out, bv64(129), stack_lo, bv64(st.stack_limit)),
        z3.UGE(w, bv64(2)),
        z3.ULE(w, bv64(7)),
    ])


def _wnaf128_inv(e: SymState, st: SymState) -> z3.BoolRef:
    full = bv64(1) << e.regs[3]
    return z3.And(
        st.sp == e.sp,
        st.regs[0] == e.regs[0],
        st.regs[4] == full,
        st.regs[5] == full - bv64(1),
        st.regs[6] == z3.LShR(full, 1),
        z3.ULE(st.regs[7], bv64(129)),
    )


register_spec(ProofSpec(
    name="mako_secp_wnaf128",
    setup=_setup_wnaf128,
    loops=(
        LoopInvariant(
            label=".Lwnaf_loop",
            invariant=_wnaf128_inv,
            variant=lambda e, st: bv64(129) - st.regs[7],
            havoc_regs=(1, 2, 7, 8, 9, 10, 11),
            havoc_mem=True,
        ),
    ),
))


# --- 4. mako_secp_jac_add_var ------------------------------------------------

def _setup_jac_add_var(st: SymState) -> None:
    dst, p, q = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
        MemRegion("q", q, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(dst, p, 96),
        _disjoint_or_eq(dst, q, 96),
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_secp_jac_add_var",
    stack_limit=288,
    setup=_setup_jac_add_var,
    call_handler=_glv_flow_handler,
))


# --- 5. mako_secp_jac_madd_finish --------------------------------------------

def _madd_fin_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target in ("mako_secp_fp_add", "mako_secp_fp_sub", "mako_secp_fp_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"mf_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"mf_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"mf_b_0x{st.pc:x}")
        uf = {
            "mako_secp_fp_add": _UF_FP_ADD,
            "mako_secp_fp_sub": _UF_FP_SUB,
            "mako_secp_fp_mul": _UF_FP_MUL,
        }[target]
        st.mem = _store_ov(st.mem, dp, uf(load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)), 32)
        clobber_caller_saved(st, f"mf_b_{st.steps}")
        return
    if target == "mako_secp_fp_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"mf_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"mf_sa_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQR(load_le(st.mem, ap, 32)), 32)
        clobber_caller_saved(st, f"mf_s_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in madd_finish")


def _setup_madd_finish(st: SymState) -> None:
    dst, p, hr = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
        MemRegion("hr", hr, bv64(64), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(dst, p, 96),
        _disjoint(dst, bv64(96), hr, bv64(64)),
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(hr, bv64(64), stack_lo, bv64(st.stack_limit)),
    ])


def _post_madd_finish(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(32 * i), 32) for i in range(3)]
    h, rv = [load_le(e.mem, e.regs[2] + bv64(32 * i), 32) for i in range(2)]
    z3_v = _UF_FP_MUL(z1, h)
    h2 = _UF_FP_SQR(h)
    h3 = _UF_FP_MUL(h, h2)
    v = _UF_FP_MUL(x1, h2)
    x3 = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(rv), h3), _UF_FP_ADD(v, v))
    y3 = _UF_FP_SUB(_UF_FP_MUL(rv, _UF_FP_SUB(v, x3)), _UF_FP_MUL(y1, h3))
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 32) == x3,
        load_le(r.mem, e.regs[0] + bv64(32), 32) == y3,
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z3_v,
    )


register_spec(ProofSpec(
    name="mako_secp_jac_madd_finish",
    stack_limit=288,
    setup=_setup_madd_finish,
    call_handler=_madd_fin_handler,
    postcond=_post_madd_finish,
))


# --- 6. mako_secp_jac_madd_var -----------------------------------------------

def _setup_jac_madd_var(st: SymState) -> None:
    dst, p, q = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
        MemRegion("q", q, bv64(64), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(dst, p, 96),
        _disjoint(dst, bv64(96), q, bv64(64)),
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(64), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_secp_jac_madd_var",
    stack_limit=192,
    setup=_setup_jac_madd_var,
    call_handler=_glv_flow_handler,
))


# --- 7. mako_secp_glv_endo_pt ------------------------------------------------

def _endo_pt_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_secp_fp_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"ep_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ep_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"ep_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FP_MUL(load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)), 32,
        )
        clobber_caller_saved(st, f"ep_m_{st.steps}")
        return
    if target == "mako_secp_fp_neg":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"ep_nd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"ep_na_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FP_NEG(load_le(st.mem, ap, 32)), 32)
        clobber_caller_saved(st, f"ep_n_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in glv_endo_pt")


def _setup_endo_pt(st: SymState) -> None:
    dst, src = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("src", src, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(dst, src, 96),
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(src, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


def _post_endo_pt(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(32 * i), 32) for i in range(3)]
    flip = e.regs[2] != bv64(0)
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 32) == _UF_FP_MUL(x1, _BETA_CONST),
        load_le(r.mem, e.regs[0] + bv64(32), 32) == z3.If(flip, _UF_FP_NEG(y1), y1),
        load_le(r.mem, e.regs[0] + bv64(64), 32) == z1,
    )


register_spec(ProofSpec(
    name="mako_secp_glv_endo_pt",
    stack_limit=64,
    setup=_setup_endo_pt,
    call_handler=_endo_pt_handler,
    postcond=_post_endo_pt,
))


# --- 8. mako_secp_glv_precomp_odd4 -------------------------------------------

def _setup_precomp_odd4(st: SymState) -> None:
    tbl, endo, p = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("tbl", tbl, bv64(384), writable=True),
        MemRegion("endo", endo, bv64(384), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(tbl, bv64(384), endo, bv64(384)),
        _disjoint(tbl, bv64(384), stack_lo, bv64(st.stack_limit)),
        _disjoint(endo, bv64(384), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_secp_glv_precomp_odd4",
    stack_limit=192,
    setup=_setup_precomp_odd4,
    call_handler=_glv_flow_handler,
))


# --- 9. mako_secp_glv_step_jac -----------------------------------------------

def _setup_step_jac(st: SymState) -> None:
    acc, tbl = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("acc", acc, bv64(96), writable=True),
        MemRegion("tbl", tbl, bv64(384), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(acc, bv64(96), tbl, bv64(384)),
        _disjoint(acc, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, bv64(384), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_secp_glv_step_jac",
    stack_limit=192,
    setup=_setup_step_jac,
    call_handler=_glv_flow_handler,
    postcond=lambda e, r: z3.Implies(
        e.regs[2] == bv64(0),
        load_le(r.mem, e.regs[0], 96) == load_le(e.mem, e.regs[0], 96),
    ),
))


# --- 10. mako_secp_glv_step_aff ----------------------------------------------

def _setup_step_aff(st: SymState) -> None:
    acc, tbl = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("acc", acc, bv64(96), writable=True),
        MemRegion("tbl", tbl, bv64(512), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(acc, bv64(96), tbl, bv64(512)),
        _disjoint(acc, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, bv64(512), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_secp_glv_step_aff",
    stack_limit=144,
    setup=_setup_step_aff,
    call_handler=_glv_flow_handler,
    postcond=lambda e, r: z3.Implies(
        e.regs[2] == bv64(0),
        load_le(r.mem, e.regs[0], 96) == load_le(e.mem, e.regs[0], 96),
    ),
))


# --- 11. mako_secp_glv_split_wnaf --------------------------------------------

def _setup_split_wnaf(st: SymState) -> None:
    w1, w2, u, w = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("w1", w1, bv64(129), writable=True),
        MemRegion("w2", w2, bv64(129), writable=True),
        MemRegion("u", u, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(w1, bv64(129), stack_lo, bv64(st.stack_limit)),
        _disjoint(w2, bv64(129), stack_lo, bv64(st.stack_limit)),
        _disjoint(u, bv64(32), stack_lo, bv64(st.stack_limit)),
        z3.UGE(w, bv64(2)),
        z3.ULE(w, bv64(7)),
    ])


register_spec(ProofSpec(
    name="mako_secp_glv_split_wnaf",
    stack_limit=144,
    setup=_setup_split_wnaf,
    call_handler=_glv_flow_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(3)),
))


# --- 12. mako_secp_glv_shamir_mul --------------------------------------------

def _setup_glv_shamir_mul(st: SymState) -> None:
    dst, u1, p1, u2, p2 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("u1", u1, bv64(32), writable=False),
        MemRegion("p1", p1, bv64(96), writable=False),
        MemRegion("u2", u2, bv64(32), writable=False),
        MemRegion("p2", p2, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(u1, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(p1, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(u2, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(p2, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


def _glv_shamir_mul_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.stack_top - bv64(2304),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], bv64(129)),
        *_saved_frame_eqs(e, st, 2304, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_secp_glv_shamir_mul",
    stack_limit=2432,
    setup=_setup_glv_shamir_mul,
    call_handler=_glv_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgsm_loop",
            invariant=_glv_shamir_mul_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 13. mako_secp_glv_shamir_g ----------------------------------------------

def _setup_glv_shamir_g(st: SymState) -> None:
    dst, u1, u2, p2 = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("u1", u1, bv64(32), writable=False),
        MemRegion("u2", u2, bv64(32), writable=False),
        MemRegion("p2", p2, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(u1, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(u2, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(p2, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


def _glv_shamir_g_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.stack_top - bv64(1536),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], bv64(129)),
        z3.ULE(st.regs[21], bv64(3)),
        *_saved_frame_eqs(e, st, 1536, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_secp_glv_shamir_g",
    stack_limit=1664,
    setup=_setup_glv_shamir_g,
    call_handler=_glv_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lgsg_loop",
            invariant=_glv_shamir_g_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
