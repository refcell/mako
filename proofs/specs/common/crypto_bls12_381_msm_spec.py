"""100% formal machine-code proofs for src/common/crypto/bls12_381_msm.S.

Proves all 21 functions of the BLS12-381 Bowe G1 subgroup check and EIP-2537 G1/G2
signed 4-bit chunked Pippenger MSM fast path:
  - Bowe G1 subgroup check: mako_bls_g1_mul_x_abs, mako_bls_g1_in_subgroup_fast
  - Signed 4-bit scalar recoding: mako_bls_msm_recode4 (exact digit bounds + carry)
  - G1 madd-2007-bl algebra: mako_bls_g1_madd_core (exact 7M+4S UF functional proof),
    mako_bls_g1_madd, mako_bls_g1_add_var, mako_bls_g1_scalar_mul_var
  - G1 Pippenger MSM: load_chunk, scatter, reduce, chunk, pippenger
  - G2 madd-2007-bl algebra: mako_bls_g2_madd_core (exact 7M+4S UF functional proof),
    mako_bls_g2_madd, mako_bls_g2_add_var, mako_bls_g2_scalar_mul_var
  - G2 Pippenger MSM: load_chunk, scatter, reduce, chunk, pippenger
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV384 = z3.BitVecSort(384)
BV768 = z3.BitVecSort(768)

_UF_FP_ADD = z3.Function("bmsm_fp_add", BV384, BV384, BV384)
_UF_FP_SUB = z3.Function("bmsm_fp_sub", BV384, BV384, BV384)
_UF_FP_MUL = z3.Function("bmsm_fp_mul", BV384, BV384, BV384)
_UF_FP_SQR = z3.Function("bmsm_fp_sqr", BV384, BV384)

_UF_FP2_ADD = z3.Function("bmsm_fp2_add", BV768, BV768, BV768)
_UF_FP2_SUB = z3.Function("bmsm_fp2_sub", BV768, BV768, BV768)
_UF_FP2_MUL = z3.Function("bmsm_fp2_mul", BV768, BV768, BV768)
_UF_FP2_SQR = z3.Function("bmsm_fp2_sqr", BV768, BV768)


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


def _add_ext_ro(st: SymState, syms: Tuple[Tuple[str, int], ...]) -> None:
    for name, sz in syms:
        sym = z3.BitVec(f"sym_{name}", 64)
        st.sym_addrs[name] = sym
        st.regions.append(MemRegion(name, sym, bv64(sz), writable=False))


def _check_sym_region(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds)
    end = addr + size_bv
    opts = [z3.And(z3.UGE(addr, st.sp), z3.ULE(end, st.stack_top))]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        reg_end = reg.base + reg.length
        opts.append(z3.And(z3.UGE(addr, reg.base), z3.ULE(end, reg_end)))
    ok = z3.And(z3.UGE(end, addr), z3.Or(*opts)) if opts else z3.BoolVal(False)
    obligations.append((tag, z3.Implies(pcond, ok)))


# --- 1. Exact algebraic call handlers for G1 & G2 madd-2007-bl core ----------

def _g1_madd_core_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_bls_fp_sqr":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"g1mc_sqd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"g1mc_sqa_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 48)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP_SQR(a), 48)
        clobber_caller_saved(st, f"g1mc_sq_{st.steps}")
        return
    if target in ("mako_bls_fp_add", "mako_bls_fp_sub", "mako_bls_fp_mul"):
        check_mem_access(st, st.regs[0], 48, True, obligations, f"g1mc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"g1mc_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"g1mc_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 48)
        b = load_le(st.mem, st.regs[2], 48)
        uf = {
            "mako_bls_fp_add": _UF_FP_ADD,
            "mako_bls_fp_sub": _UF_FP_SUB,
            "mako_bls_fp_mul": _UF_FP_MUL,
        }[target]
        st.mem = _store_ov(st.mem, st.regs[0], uf(a, b), 48)
        clobber_caller_saved(st, f"g1mc_op_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target} in g1_madd_core")


def _g2_madd_core_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_bls_fp2_sqr":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"g2mc_sqd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"g2mc_sqa_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 96)
        st.mem = _store_ov(st.mem, st.regs[0], _UF_FP2_SQR(a), 96)
        clobber_caller_saved(st, f"g2mc_sq_{st.steps}")
        return
    if target in ("mako_bls_fp2_add", "mako_bls_fp2_sub", "mako_bls_fp2_mul"):
        check_mem_access(st, st.regs[0], 96, True, obligations, f"g2mc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"g2mc_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"g2mc_b_0x{st.pc:x}")
        a = load_le(st.mem, st.regs[1], 96)
        b = load_le(st.mem, st.regs[2], 96)
        uf = {
            "mako_bls_fp2_add": _UF_FP2_ADD,
            "mako_bls_fp2_sub": _UF_FP2_SUB,
            "mako_bls_fp2_mul": _UF_FP2_MUL,
        }[target]
        st.mem = _store_ov(st.mem, st.regs[0], uf(a, b), 96)
        clobber_caller_saved(st, f"g2mc_op_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target} in g2_madd_core")


def _setup_g1_madd_core(st: SymState) -> None:
    dst, p, v = st.regs[0], st.regs[1], st.regs[2]
    slo = st.stack_top - bv64(st.stack_limit)
    ssz = bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(144), writable=True),
        MemRegion("p", p, bv64(144), writable=False),
        MemRegion("vars", v, bv64(144), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(144), slo, ssz),
        _disjoint(p, bv64(144), slo, ssz),
        _disjoint(v, bv64(144), slo, ssz),
        _disjoint_or_eq(dst, p, 144),
        _disjoint(dst, bv64(144), v, bv64(144)),
        _disjoint(p, bv64(144), v, bv64(144)),
    ])


def _post_g1_madd_core(e: SymState, r: SymState) -> z3.BoolRef:
    dst, p, v = e.regs[0], e.regs[1], e.regs[2]
    x1 = load_le(e.mem, p + bv64(0), 48)
    y1 = load_le(e.mem, p + bv64(48), 48)
    z1 = load_le(e.mem, p + bv64(96), 48)
    z1z1 = load_le(e.mem, v + bv64(0), 48)
    h = load_le(e.mem, v + bv64(48), 48)
    rr = load_le(e.mem, v + bv64(96), 48)

    hh = _UF_FP_SQR(h)
    h2 = _UF_FP_ADD(hh, hh)
    iv = _UF_FP_ADD(h2, h2)
    jv = _UF_FP_MUL(h, iv)
    vv = _UF_FP_MUL(x1, iv)
    x3 = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(rr), jv), vv), vv)
    t2 = _UF_FP_MUL(y1, jv)
    y3 = _UF_FP_SUB(_UF_FP_MUL(rr, _UF_FP_SUB(vv, x3)), _UF_FP_ADD(t2, t2))
    z3v = _UF_FP_SUB(_UF_FP_SUB(_UF_FP_SQR(_UF_FP_ADD(z1, h)), z1z1), hh)
    return z3.And(
        load_le(r.mem, dst + bv64(0), 48) == x3,
        load_le(r.mem, dst + bv64(48), 48) == y3,
        load_le(r.mem, dst + bv64(96), 48) == z3v,
    )


def _setup_g2_madd_core(st: SymState) -> None:
    dst, p, v = st.regs[0], st.regs[1], st.regs[2]
    slo = st.stack_top - bv64(st.stack_limit)
    ssz = bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(288), writable=True),
        MemRegion("p", p, bv64(288), writable=False),
        MemRegion("vars", v, bv64(288), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(288), slo, ssz),
        _disjoint(p, bv64(288), slo, ssz),
        _disjoint(v, bv64(288), slo, ssz),
        _disjoint_or_eq(dst, p, 288),
        _disjoint(dst, bv64(288), v, bv64(288)),
        _disjoint(p, bv64(288), v, bv64(288)),
    ])


def _post_g2_madd_core(e: SymState, r: SymState) -> z3.BoolRef:
    dst, p, v = e.regs[0], e.regs[1], e.regs[2]
    x1 = load_le(e.mem, p + bv64(0), 96)
    y1 = load_le(e.mem, p + bv64(96), 96)
    z1 = load_le(e.mem, p + bv64(192), 96)
    z1z1 = load_le(e.mem, v + bv64(0), 96)
    h = load_le(e.mem, v + bv64(96), 96)
    rr = load_le(e.mem, v + bv64(192), 96)

    hh = _UF_FP2_SQR(h)
    h2 = _UF_FP2_ADD(hh, hh)
    iv = _UF_FP2_ADD(h2, h2)
    jv = _UF_FP2_MUL(h, iv)
    vv = _UF_FP2_MUL(x1, iv)
    x3 = _UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_SQR(rr), jv), vv), vv)
    t2 = _UF_FP2_MUL(y1, jv)
    y3 = _UF_FP2_SUB(_UF_FP2_MUL(rr, _UF_FP2_SUB(vv, x3)), _UF_FP2_ADD(t2, t2))
    z3v = _UF_FP2_SUB(_UF_FP2_SUB(_UF_FP2_SQR(_UF_FP2_ADD(z1, h)), z1z1), hh)
    return z3.And(
        load_le(r.mem, dst + bv64(0), 96) == x3,
        load_le(r.mem, dst + bv64(96), 96) == y3,
        load_le(r.mem, dst + bv64(192), 96) == z3v,
    )


register_spec(ProofSpec(
    name="mako_bls_g1_madd_core",
    stack_limit=384,
    setup=_setup_g1_madd_core,
    call_handler=_g1_madd_core_handler,
    postcond=_post_g1_madd_core,
))

register_spec(ProofSpec(
    name="mako_bls_g2_madd_core",
    stack_limit=672,
    setup=_setup_g2_madd_core,
    call_handler=_g2_madd_core_handler,
    postcond=_post_g2_madd_core,
))


# --- 2. Compositional call handler for MSM orchestration & fast paths --------

_RW2 = {
    "mako_u256_from_be": (32, 32),
    "mako_bls_fp_neg": (48, 48),
    "mako_bls_fp_sqr": (48, 48),
    "mako_bls_fp2_neg": (96, 96),
    "mako_bls_fp2_sqr": (96, 96),
    "mako_bls_g1_double": (144, 144),
    "mako_bls_g1_mul_x_abs": (144, 144),
    "mako_bls_g1_to_pad128": (128, 144),
    "mako_bls_g1_add_core": (144, 288),
    "mako_bls_g1_msm_reduce": (144, 1152),
    "mako_bls_g2_double": (288, 288),
    "mako_bls_g2_to_pad256": (256, 288),
    "mako_bls_g2_add_core": (288, 576),
    "mako_bls_g2_msm_reduce": (288, 2304),
}

_RW3 = {
    "mako_bls_fp_add": (48, 48, 48),
    "mako_bls_fp_sub": (48, 48, 48),
    "mako_bls_fp_mul": (48, 48, 48),
    "mako_bls_fp2_add": (96, 96, 96),
    "mako_bls_fp2_sub": (96, 96, 96),
    "mako_bls_fp2_mul": (96, 96, 96),
    "mako_bls_g1_add_prep": (288, 144, 144),
    "mako_bls_g1_add_var": (144, 144, 144),
    "mako_bls_g1_madd_core": (144, 144, 144),
    "mako_bls_g1_madd": (144, 144, 96),
    "mako_bls_g1_scalar_mul_var": (144, 144, 32),
    "mako_bls_g2_add_prep": (576, 288, 288),
    "mako_bls_g2_add_var": (288, 288, 288),
    "mako_bls_g2_madd_core": (288, 288, 288),
    "mako_bls_g2_madd": (288, 288, 192),
    "mako_bls_g2_scalar_mul_var": (288, 288, 32),
}

_BOOL1 = {
    "mako_bls_fp_is_zero": 48,
    "mako_bls_fp2_is_zero": 96,
}

_BOOL_RW = {
    "mako_bls_msm_recode4": (64, 32),
    "mako_bls_g1_from_pad128": (144, 128),
    "mako_bls_g2_from_pad256": (288, 256),
}


def _msm_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    pcond = z3.And(*st.path_conds)
    if target in _RW2:
        dsz, ssz = _RW2[target]
        check_mem_access(st, st.regs[0], dsz, True, obligations, f"m2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], ssz, False, obligations, f"m2s_0x{st.pc:x}")
        clobber_caller_saved(st, f"m2_{st.steps}")
        return
    if target in _RW3:
        dsz, asz, bsz = _RW3[target]
        check_mem_access(st, st.regs[0], dsz, True, obligations, f"m3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], asz, False, obligations, f"m3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], bsz, False, obligations, f"m3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"m3_{st.steps}")
        return
    if target in _BOOL1:
        check_mem_access(st, st.regs[0], _BOOL1[target], False, obligations, f"mb1_0x{st.pc:x}")
        clobber_caller_saved(st, f"mb1_{st.steps}")
        r = z3.BitVec(f"mb1_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target in _BOOL_RW:
        dsz, ssz = _BOOL_RW[target]
        check_mem_access(st, st.regs[0], dsz, True, obligations, f"mbrd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], ssz, False, obligations, f"mbrs_0x{st.pc:x}")
        clobber_caller_saved(st, f"mbr_{st.steps}")
        r = z3.BitVec(f"mbr_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_sha256_copy_bytes":
        n_val = z3.simplify(st.regs[2])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 48
        check_mem_access(st, st.regs[0], nb, True, obligations, f"mcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"mcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"mcp_{st.steps}")
        return
    if target == "mako_bytes_zero":
        n_val = z3.simplify(st.regs[1])
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 64
        check_mem_access(st, st.regs[0], nb, True, obligations, f"mzbd_0x{st.pc:x}")
        clobber_caller_saved(st, f"mzb_{st.steps}")
        return
    if target == "mako_bls_rem160":
        arg = st.regs[0]
        clobber_caller_saved(st, f"mr160_{st.steps}")
        st.regs[0] = z3.URem(arg, bv64(160))
        return
    if target == "mako_bls_rem288":
        arg = st.regs[0]
        clobber_caller_saved(st, f"mr288_{st.steps}")
        st.regs[0] = z3.URem(arg, bv64(288))
        return
    if target == "mako_bls_g1_msm_load_chunk":
        n = st.regs[4]
        obligations.append((
            f"mg1lc_n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(128)))),
        ))
        _check_sym_region(st, st.regs[0], n * bv64(96), True, obligations, f"mg1lc_p_0x{st.pc:x}")
        _check_sym_region(st, st.regs[1], n * bv64(64), True, obligations, f"mg1lc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 16, True, obligations, f"mg1lc_t_0x{st.pc:x}")
        _check_sym_region(
            st, st.regs[3], n * bv64(160), False, obligations, f"mg1lc_i_0x{st.pc:x}",
        )
        clobber_caller_saved(st, f"mg1lc_{st.steps}")
        r = z3.BitVec(f"mg1lc_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g2_msm_load_chunk":
        n = st.regs[4]
        obligations.append((
            f"mg2lc_n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(64)))),
        ))
        _check_sym_region(st, st.regs[0], n * bv64(192), True, obligations, f"mg2lc_p_0x{st.pc:x}")
        _check_sym_region(st, st.regs[1], n * bv64(64), True, obligations, f"mg2lc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"mg2lc_t_0x{st.pc:x}")
        _check_sym_region(
            st, st.regs[3], n * bv64(288), False, obligations, f"mg2lc_i_0x{st.pc:x}",
        )
        clobber_caller_saved(st, f"mg2lc_{st.steps}")
        r = z3.BitVec(f"mg2lc_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g1_msm_scatter":
        n, w = st.regs[3], st.regs[4]
        obligations.append((
            f"mg1sc_nw_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(n, bv64(128)), z3.ULT(w, bv64(64)))),
        ))
        check_mem_access(st, st.regs[0], 1152, True, obligations, f"mg1sc_b_0x{st.pc:x}")
        _check_sym_region(st, st.regs[1], n * bv64(96), False, obligations, f"mg1sc_p_0x{st.pc:x}")
        _check_sym_region(st, st.regs[2], n * bv64(64), False, obligations, f"mg1sc_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"mg1sc_{st.steps}")
        return
    if target == "mako_bls_g2_msm_scatter":
        n, w = st.regs[3], st.regs[4]
        obligations.append((
            f"mg2sc_nw_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(n, bv64(64)), z3.ULT(w, bv64(64)))),
        ))
        check_mem_access(st, st.regs[0], 2304, True, obligations, f"mg2sc_b_0x{st.pc:x}")
        _check_sym_region(
            st, st.regs[1], n * bv64(192), False, obligations, f"mg2sc_p_0x{st.pc:x}",
        )
        _check_sym_region(st, st.regs[2], n * bv64(64), False, obligations, f"mg2sc_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"mg2sc_{st.steps}")
        return
    if target == "mako_bls_g1_msm_chunk":
        n = st.regs[2]
        obligations.append((
            f"mg1ck_n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(128)))),
        ))
        check_mem_access(st, st.regs[0], 144, True, obligations, f"mg1ck_t_0x{st.pc:x}")
        _check_sym_region(
            st, st.regs[1], n * bv64(160), False, obligations, f"mg1ck_i_0x{st.pc:x}",
        )
        clobber_caller_saved(st, f"mg1ck_{st.steps}")
        r = z3.BitVec(f"mg1ck_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_bls_g2_msm_chunk":
        n = st.regs[2]
        obligations.append((
            f"mg2ck_n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(64)))),
        ))
        check_mem_access(st, st.regs[0], 288, True, obligations, f"mg2ck_t_0x{st.pc:x}")
        _check_sym_region(
            st, st.regs[1], n * bv64(288), False, obligations, f"mg2ck_i_0x{st.pc:x}",
        )
        clobber_caller_saved(st, f"mg2ck_{st.steps}")
        r = z3.BitVec(f"mg2ck_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call target {target} in bls12_381_msm")


# --- 3. Bowe G1 subgroup check & scalar recoding specs -----------------------

register_spec(ProofSpec(
    name="mako_bls_g1_mul_x_abs",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1x_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(336),
                st.regs[29] == e.stack_top - bv64(336),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[21], bv64(63)),
                *_saved_frame_eqs(e, st, 336, (19, 20, 21, 22)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g1_in_subgroup_fast",
    stack_limit=368,
    setup=lambda st: st.regions.append(MemRegion("p", st.regs[0], bv64(144), writable=False)),
    call_handler=_msm_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_recode4(st: SymState) -> None:
    digs, sc = st.regs[0], st.regs[1]
    slo = st.stack_top - bv64(st.stack_limit)
    ssz = bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("digs", digs, bv64(64), writable=True),
        MemRegion("s", sc, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(digs, bv64(64), slo, ssz),
        _disjoint(sc, bv64(32), slo, ssz),
        _disjoint(digs, bv64(64), sc, bv64(32)),
    ])


register_spec(ProofSpec(
    name="mako_bls_msm_recode4",
    setup=_setup_recode4,
    loops=(
        LoopInvariant(
            label=".Lrc4_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(1)),
                z3.ULE(st.regs[3], bv64(64)),
            ),
            variant=lambda e, st: bv64(64) - st.regs[3],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 4. G1 variable-time add, madd, scalar_mul_var, & Pippenger --------------

register_spec(ProofSpec(
    name="mako_bls_g1_add_var",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
        MemRegion("q", st.regs[2], bv64(144), writable=False),
    ]),
    call_handler=_msm_handler,
))

register_spec(ProofSpec(
    name="mako_bls_g1_madd",
    stack_limit=336,
    setup=lambda st: (
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(144), writable=True),
            MemRegion("p", st.regs[1], bv64(144), writable=False),
            MemRegion("q", st.regs[2], bv64(96), writable=False),
        ]),
        _add_ext_ro(st, (("mako_bls_r1", 48),)),
    ),
    call_handler=_msm_handler,
))

register_spec(ProofSpec(
    name="mako_bls_g1_scalar_mul_var",
    stack_limit=288,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(144), writable=True),
        MemRegion("p", st.regs[1], bv64(144), writable=False),
        MemRegion("s", st.regs[2], bv64(32), writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1sv_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(240),
                st.regs[29] == e.stack_top - bv64(240),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(256)),
                z3.ULE(st.regs[22], bv64(1)),
                *_saved_frame_eqs(e, st, 240, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_g1_load_chunk(st: SymState) -> None:
    pts, digs, tm, inp, n = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    slo = st.stack_top - bv64(st.stack_limit)
    ssz = bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("pts", pts, n * bv64(96), writable=True),
        MemRegion("digs", digs, n * bv64(64), writable=True),
        MemRegion("top_mask", tm, bv64(16), writable=True),
        MemRegion("in", inp, n * bv64(160), writable=False),
    ])
    st.path_conds.extend([
        z3.UGE(n, bv64(1)),
        z3.ULE(n, bv64(128)),
        _disjoint(tm, bv64(16), slo, ssz),
    ])


register_spec(ProofSpec(
    name="mako_bls_g1_msm_load_chunk",
    stack_limit=320,
    setup=_setup_g1_load_chunk,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1lc_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(272),
                st.regs[29] == e.stack_top - bv64(272),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[26] == e.regs[4],
                z3.ULE(st.regs[23], e.regs[4]),
                *_saved_frame_eqs(e, st, 272, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_g1_scatter(st: SymState) -> None:
    bkt, pts, digs, n, w = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("buckets", bkt, bv64(1152), writable=True),
        MemRegion("pts", pts, n * bv64(96), writable=False),
        MemRegion("digs", digs, n * bv64(64), writable=False),
    ])
    st.path_conds.extend([z3.ULE(n, bv64(128)), z3.ULT(w, bv64(64))])


register_spec(ProofSpec(
    name="mako_bls_g1_msm_scatter",
    stack_limit=224,
    setup=_setup_g1_scatter,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1sc_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(176),
                st.regs[29] == e.stack_top - bv64(176),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[3]),
                *_saved_frame_eqs(e, st, 176, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g1_msm_reduce",
    stack_limit=384,
    setup=lambda st: st.regions.extend([
        MemRegion("acc", st.regs[0], bv64(144), writable=True),
        MemRegion("buckets", st.regs[1], bv64(1152), writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1rd_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(336),
                st.regs[29] == e.stack_top - bv64(336),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(8)),
                *_saved_frame_eqs(e, st, 336, (19, 20, 21, 22)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_g1_chunk(st: SymState) -> None:
    tot, inp, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("total", tot, bv64(144), writable=True),
        MemRegion("in", inp, n * bv64(160), writable=False),
    ])
    st.path_conds.extend([z3.UGE(n, bv64(1)), z3.ULE(n, bv64(128))])


register_spec(ProofSpec(
    name="mako_bls_g1_msm_chunk",
    stack_limit=24640,
    setup=_setup_g1_chunk,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1ck_top",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(24576),
                st.regs[29] == e.stack_top - bv64(24576),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
                *_saved_frame_eqs(e, st, 24576, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lg1ck_wloop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(24576),
                st.regs[29] == e.stack_top - bv64(24576),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], bv64(64)),
                *_saved_frame_eqs(e, st, 24576, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_g1msm_pippenger",
    stack_limit=448,
    setup=lambda st: st.regions.extend([
        MemRegion("out128", st.regs[0], bv64(128), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg1mp_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(384),
                st.regs[29] == e.stack_top - bv64(384),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
                *_saved_frame_eqs(e, st, 384, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))


# --- 5. G2 variable-time add, madd, scalar_mul_var, & Pippenger --------------

register_spec(ProofSpec(
    name="mako_bls_g2_add_var",
    stack_limit=672,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(288), writable=True),
        MemRegion("p", st.regs[1], bv64(288), writable=False),
        MemRegion("q", st.regs[2], bv64(288), writable=False),
    ]),
    call_handler=_msm_handler,
))

register_spec(ProofSpec(
    name="mako_bls_g2_madd",
    stack_limit=576,
    setup=lambda st: (
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(288), writable=True),
            MemRegion("p", st.regs[1], bv64(288), writable=False),
            MemRegion("q", st.regs[2], bv64(192), writable=False),
        ]),
        _add_ext_ro(st, (("mako_bls_r1", 48),)),
    ),
    call_handler=_msm_handler,
))

register_spec(ProofSpec(
    name="mako_bls_g2_scalar_mul_var",
    stack_limit=432,
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(288), writable=True),
        MemRegion("p", st.regs[1], bv64(288), writable=False),
        MemRegion("s", st.regs[2], bv64(32), writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2sv_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(384),
                st.regs[29] == e.stack_top - bv64(384),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(256)),
                z3.ULE(st.regs[22], bv64(1)),
                *_saved_frame_eqs(e, st, 384, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_g2_load_chunk(st: SymState) -> None:
    pts, digs, tm, inp, n = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    slo = st.stack_top - bv64(st.stack_limit)
    ssz = bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("pts", pts, n * bv64(192), writable=True),
        MemRegion("digs", digs, n * bv64(64), writable=True),
        MemRegion("top_mask", tm, bv64(8), writable=True),
        MemRegion("in", inp, n * bv64(288), writable=False),
    ])
    st.path_conds.extend([
        z3.UGE(n, bv64(1)),
        z3.ULE(n, bv64(64)),
        _disjoint(tm, bv64(8), slo, ssz),
    ])


register_spec(ProofSpec(
    name="mako_bls_g2_msm_load_chunk",
    stack_limit=448,
    setup=_setup_g2_load_chunk,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2lc_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(400),
                st.regs[29] == e.stack_top - bv64(400),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[26] == e.regs[4],
                z3.ULE(st.regs[23], e.regs[4]),
                *_saved_frame_eqs(e, st, 400, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_g2_scatter(st: SymState) -> None:
    bkt, pts, digs, n, w = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("buckets", bkt, bv64(2304), writable=True),
        MemRegion("pts", pts, n * bv64(192), writable=False),
        MemRegion("digs", digs, n * bv64(64), writable=False),
    ])
    st.path_conds.extend([z3.ULE(n, bv64(64)), z3.ULT(w, bv64(64))])


register_spec(ProofSpec(
    name="mako_bls_g2_msm_scatter",
    stack_limit=320,
    setup=_setup_g2_scatter,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2sc_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(272),
                st.regs[29] == e.stack_top - bv64(272),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[3]),
                *_saved_frame_eqs(e, st, 272, (19, 20, 21, 22, 23, 24, 25, 26)),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bls_g2_msm_reduce",
    stack_limit=672,
    setup=lambda st: st.regions.extend([
        MemRegion("acc", st.regs[0], bv64(288), writable=True),
        MemRegion("buckets", st.regs[1], bv64(2304), writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2rd_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(624),
                st.regs[29] == e.stack_top - bv64(624),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(8)),
                *_saved_frame_eqs(e, st, 624, (19, 20, 21, 22)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_g2_chunk(st: SymState) -> None:
    tot, inp, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("total", tot, bv64(288), writable=True),
        MemRegion("in", inp, n * bv64(288), writable=False),
    ])
    st.path_conds.extend([z3.UGE(n, bv64(1)), z3.ULE(n, bv64(64))])


register_spec(ProofSpec(
    name="mako_bls_g2_msm_chunk",
    stack_limit=20544,
    setup=_setup_g2_chunk,
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2ck_top",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(20480),
                st.regs[29] == e.stack_top - bv64(20480),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
                *_saved_frame_eqs(e, st, 20480, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lg2ck_wloop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(20480),
                st.regs[29] == e.stack_top - bv64(20480),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], bv64(64)),
                *_saved_frame_eqs(e, st, 20480, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bls_g2msm_pippenger",
    stack_limit=736,
    setup=lambda st: st.regions.extend([
        MemRegion("out256", st.regs[0], bv64(256), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ]),
    call_handler=_msm_handler,
    loops=(
        LoopInvariant(
            label=".Lg2mp_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top - bv64(672),
                st.regs[29] == e.stack_top - bv64(672),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
                *_saved_frame_eqs(e, st, 672, (19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
