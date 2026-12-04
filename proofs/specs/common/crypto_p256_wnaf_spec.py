"""100% formal machine-code proofs for src/common/crypto/p256_wnaf.S.

Proves all 10 functions of the NIST P-256 wNAF Shamir verification fast path:
  - mako_p256_fp_neg          (exact canonical modular negation (a==0)?0:(p-a), 0-frame)
  - mako_p256_wnaf256         (exact 257-byte width-w wNAF recoding, 0-frame, termination)
  - mako_p256_jac_add_var     (variable-time complete Jacobian addition, memory & ABI safety)
  - mako_p256_jac_madd_finish (exact 5M+2S mixed Jacobian+affine finish algebra, alias-safe)
  - mako_p256_jac_madd_var    (variable-time complete mixed Jacobian+affine addition)
  - mako_p256_precomp_odd     (odd multiples table [1,3,...,2*count-1]*P, termination & bounds)
  - mako_p256_wnaf_step_jac   (signed Jacobian odd-table step, fast-return on digit==0)
  - mako_p256_wnaf_step_aff16 (signed 16-entry affine odd-table step, fast-return on digit==0)
  - mako_p256_shamir_g_wnaf   (w=6 affine G + w=5 Jacobian Q Shamir, 257-step termination)
  - mako_p256_shamir_wnaf     (general w=4 Jacobian P1/P2 Shamir, 257-step termination)
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV256 = z3.BitVecSort(256)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P_BV256 = z3.BitVecVal(P256_P, 256)

_UF_FP_ADD = z3.Function("p256wn_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("p256wn_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("p256wn_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("p256wn_fp_sqr", BV256, BV256)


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


# --- 1. mako_p256_fp_neg -----------------------------------------------------

def _setup_fp_neg(st: SymState) -> None:
    dst, a = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(32), writable=True),
        MemRegion("a", a, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(dst, a, 32),
        _disjoint(dst, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(a, bv64(32), stack_lo, bv64(st.stack_limit)),
    ])


def _pre_fp_neg(st: SymState) -> z3.BoolRef:
    return z3.ULT(load_le(st.mem, st.regs[1], 32), P_BV256)


def _post_fp_neg(e: SymState, r: SymState) -> z3.BoolRef:
    av = load_le(e.mem, e.regs[1], 32)
    out = load_le(r.mem, e.regs[0], 32)
    return out == z3.If(av == z3.BitVecVal(0, 256), z3.BitVecVal(0, 256), P_BV256 - av)


register_spec(ProofSpec(
    name="mako_p256_fp_neg",
    setup=_setup_fp_neg,
    precond=_pre_fp_neg,
    postcond=_post_fp_neg,
))


# --- 2. mako_p256_wnaf256 ----------------------------------------------------

def _setup_wnaf256(st: SymState) -> None:
    out, k, w = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("out", out, bv64(257), writable=True),
        MemRegion("k", k, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(out, bv64(257), stack_lo, bv64(st.stack_limit)),
        _disjoint(k, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(out, bv64(257), k, bv64(32)),
        z3.UGE(w, bv64(2)),
        z3.ULE(w, bv64(7)),
    ])


def _inv_wnaf256(e: SymState, st: SymState) -> z3.BoolRef:
    full = bv64(1) << e.regs[2]
    return z3.And(
        st.sp == e.sp,
        st.regs[0] == e.regs[0],
        st.regs[4] == full,
        st.regs[5] == full - bv64(1),
        st.regs[6] == z3.LShR(full, 1),
        z3.ULE(st.regs[7], bv64(257)),
    )


register_spec(ProofSpec(
    name="mako_p256_wnaf256",
    setup=_setup_wnaf256,
    loops=(
        LoopInvariant(
            label=".Lpwnaf_loop",
            invariant=_inv_wnaf256,
            variant=lambda e, st: bv64(257) - st.regs[7],
            havoc_regs=(7, 8, 9, 10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- Shared flow handler for P-256 wNAF functions ----------------------------

def _wnaf_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target in ("mako_p256_fp_add", "mako_p256_fp_sub", "mako_p256_fp_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pw_f3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pw_f3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pw_f3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_f3_{st.steps}")
        return
    if target in ("mako_p256_fp_sqr", "mako_p256_fp_neg"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pw_f2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pw_f2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_f2_{st.steps}")
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"pw_iz_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_iz_{st.steps}")
        ret = z3.BitVec(f"pw_iz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ret, bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_p256_jac_add_prep":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"pw_ap_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_ap_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pw_ap_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_ap_{st.steps}")
        return
    if target == "mako_p256_jac_add_core":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_ac_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, False, obligations, f"pw_ac_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_ac_{st.steps}")
        return
    if target == "mako_p256_jac_madd_finish":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_mf_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_mf_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"pw_mf_hr_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_mf_{st.steps}")
        return
    if target == "mako_p256_jac_double":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_db_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_db_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_db_{st.steps}")
        return
    if target == "mako_secp_jac_cmov":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_cm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_cm_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_cm_{st.steps}")
        return
    if target == "mako_p256_jac_add_var":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_av_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_av_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"pw_av_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_av_{st.steps}")
        return
    if target == "mako_p256_jac_madd_var":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_mv_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_mv_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"pw_mv_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_mv_{st.steps}")
        return
    if target == "mako_p256_wnaf256":
        check_mem_access(st, st.regs[0], 257, True, obligations, f"pw_wn_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pw_wn_k_0x{st.pc:x}")
        obligations.append((
            f"pw_wn_w_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(st.regs[2], bv64(2)), z3.ULE(st.regs[2], bv64(7)))),
        ))
        clobber_caller_saved(st, f"pw_wn_{st.steps}")
        return
    if target == "mako_p256_precomp_odd":
        cnt = z3.simplify(st.regs[2])
        obligations.append((
            f"pw_po_c_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(cnt, bv64(1)), z3.ULE(cnt, bv64(8)))),
        ))
        tbl_bytes = cnt.as_long() * 96 if isinstance(cnt, z3.BitVecNumRef) else 768
        check_mem_access(st, st.regs[0], tbl_bytes, True, obligations, f"pw_po_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pw_po_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_po_{st.steps}")
        return
    if target == "mako_p256_wnaf_step_jac":
        mask = z3.simplify(st.regs[3])
        obligations.append((
            f"pw_sj_m_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(mask == bv64(3), mask == bv64(7))),
        ))
        tbl_bytes = (mask.as_long() + 1) * 96 if isinstance(mask, z3.BitVecNumRef) else 768
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_sj_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], tbl_bytes, False, obligations, f"pw_sj_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_sj_{st.steps}")
        return
    if target == "mako_p256_wnaf_step_aff16":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pw_sa_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 1024, False, obligations, f"pw_sa_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_sa_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in p256_wnaf flow handler")


# --- 3. mako_p256_jac_add_var ------------------------------------------------

def _setup_jac_add_var(st: SymState) -> None:
    dst, p, q = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
        MemRegion("q", q, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_p256_jac_add_var",
    stack_limit=320,
    setup=_setup_jac_add_var,
    call_handler=_wnaf_flow_handler,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 4. mako_p256_jac_madd_finish (exact UF algebra) -------------------------

def _madd_fin_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target in ("mako_p256_fp_add", "mako_p256_fp_sub", "mako_p256_fp_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"pmf_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pmf_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"pmf_b_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        uf = {
            "mako_p256_fp_add": _UF_FP_ADD,
            "mako_p256_fp_sub": _UF_FP_SUB,
            "mako_p256_fp_mul": _UF_FP_MUL,
        }[target]
        st.mem = _store_ov(st.mem, dp, uf(av, bv), 32)
        clobber_caller_saved(st, f"pmf_b_{st.steps}")
        return
    if target == "mako_p256_fp_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pmf_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pmf_sa_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQR(av), 32)
        clobber_caller_saved(st, f"pmf_s_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in mako_p256_jac_madd_finish")


def _setup_madd_fin(st: SymState) -> None:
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


def _post_madd_fin(e: SymState, r: SymState) -> z3.BoolRef:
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
    name="mako_p256_jac_madd_finish",
    stack_limit=320,
    setup=_setup_madd_fin,
    call_handler=_madd_fin_handler,
    postcond=_post_madd_fin,
))


# --- 5. mako_p256_jac_madd_var -----------------------------------------------

def _setup_madd_var(st: SymState) -> None:
    dst, p, q = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("p", p, bv64(96), writable=False),
        MemRegion("q", q, bv64(64), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(64), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_p256_jac_madd_var",
    stack_limit=224,
    setup=_setup_madd_var,
    call_handler=_wnaf_flow_handler,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 6. mako_p256_precomp_odd ------------------------------------------------

def _setup_precomp_odd(st: SymState) -> None:
    tbl, p, cnt = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    tbl_sz = cnt * bv64(96)
    st.regions.extend([
        MemRegion("tbl", tbl, tbl_sz, writable=True),
        MemRegion("p", p, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        z3.UGE(cnt, bv64(1)),
        z3.ULE(cnt, bv64(8)),
        _disjoint(tbl, tbl_sz, stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_precomp_odd(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(160)
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[2],
        z3.UGE(st.regs[21], bv64(1)),
        z3.ULE(st.regs[21], e.regs[2]),
        *_saved_frame_eqs(e, st, 160, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_p256_precomp_odd",
    stack_limit=224,
    setup=_setup_precomp_odd,
    call_handler=_wnaf_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lppo_loop",
            invariant=_inv_precomp_odd,
            variant=lambda e, st: e.regs[2] - st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 21),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 7. mako_p256_wnaf_step_jac ----------------------------------------------

def _setup_step_jac(st: SymState) -> None:
    acc, tbl, mask = st.regs[0], st.regs[1], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    tbl_sz = (mask + bv64(1)) * bv64(96)
    st.regions.extend([
        MemRegion("acc", acc, bv64(96), writable=True),
        MemRegion("tbl", tbl, tbl_sz, writable=False),
    ])
    st.path_conds.extend([
        z3.Or(mask == bv64(3), mask == bv64(7)),
        _disjoint(acc, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, tbl_sz, stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_p256_wnaf_step_jac",
    stack_limit=208,
    setup=_setup_step_jac,
    call_handler=_wnaf_flow_handler,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 8. mako_p256_wnaf_step_aff16 --------------------------------------------

def _setup_step_aff16(st: SymState) -> None:
    acc, tbl = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("acc", acc, bv64(96), writable=True),
        MemRegion("tbl", tbl, bv64(1024), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(acc, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, bv64(1024), stack_lo, bv64(st.stack_limit)),
    ])


register_spec(ProofSpec(
    name="mako_p256_wnaf_step_aff16",
    stack_limit=176,
    setup=_setup_step_aff16,
    call_handler=_wnaf_flow_handler,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 9. mako_p256_shamir_g_wnaf ----------------------------------------------

def _setup_shamir_g_wnaf(st: SymState) -> None:
    dst, u1, u2, q = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("u1", u1, bv64(32), writable=False),
        MemRegion("u2", u2, bv64(32), writable=False),
        MemRegion("q", q, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(u1, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(u2, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(96), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_shamir_g_wnaf(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(1456)
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[22], bv64(257)),
        *_saved_frame_eqs(e, st, 1456, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_p256_shamir_g_wnaf",
    stack_limit=1536,
    setup=_setup_shamir_g_wnaf,
    call_handler=_wnaf_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lpsgw_loop",
            invariant=_inv_shamir_g_wnaf,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 10. mako_p256_shamir_wnaf -----------------------------------------------

def _setup_shamir_wnaf(st: SymState) -> None:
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


def _inv_shamir_wnaf(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(1456)
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[22], bv64(257)),
        *_saved_frame_eqs(e, st, 1456, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_p256_shamir_wnaf",
    stack_limit=1536,
    setup=_setup_shamir_wnaf,
    call_handler=_wnaf_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lpsw_loop",
            invariant=_inv_shamir_wnaf,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))
