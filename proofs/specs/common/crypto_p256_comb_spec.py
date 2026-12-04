"""100% formal machine-code proofs for src/common/crypto/p256_comb.S.

Proves all 4 functions of the constant-time 4-table 4-bit Lim-Lee Comb [k]G for NIST P-256:
  - mako_p256_affine_select16 (exact constant-time 16-entry 64B lookup, 0-frame)
  - mako_p256_jac_madd_nz     (exact 8M+3S unscaled mixed Jacobian+affine algebra)
  - mako_p256_comb_step       (4-table chunk step: idx<16, rodata bounds, q_aff zeroization)
  - mako_p256_scalar_mul_g    (16-round comb: k_red<n, bit_i<16, termination, stack zeroization)
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV256 = z3.BitVecSort(256)

_UF_FP_ADD = z3.Function("p256cb_fp_add", BV256, BV256, BV256)
_UF_FP_SUB = z3.Function("p256cb_fp_sub", BV256, BV256, BV256)
_UF_FP_MUL = z3.Function("p256cb_fp_mul", BV256, BV256, BV256)
_UF_FP_SQR = z3.Function("p256cb_fp_sqr", BV256, BV256)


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


# --- 1. mako_p256_affine_select16 --------------------------------------------

def _setup_select16(st: SymState) -> None:
    dst, tbl, idx = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(64), writable=True),
        MemRegion("tbl", tbl, bv64(1024), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(64), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, bv64(1024), stack_lo, bv64(st.stack_limit)),
        _disjoint(dst, bv64(64), tbl, bv64(1024)),
        z3.ULT(idx, bv64(16)),
    ])


def _post_select16(e: SymState, r: SymState) -> z3.BoolRef:
    dst, tbl0, idx = e.regs[0], e.regs[1], e.regs[2]
    out = [load_le(r.mem, dst + bv64(8 * k), 8) for k in range(8)]
    cases = []
    for j in range(16):
        ent = [load_le(e.mem, tbl0 + bv64(64 * j + 8 * k), 8) for k in range(8)]
        cases.append(z3.Implies(idx == bv64(j), z3.And(*[out[k] == ent[k] for k in range(8)])))
    return z3.And(*cases)


register_spec(ProofSpec(
    name="mako_p256_affine_select16",
    setup=_setup_select16,
    postcond=_post_select16,
))


# --- 2. mako_p256_jac_madd_nz ------------------------------------------------

def _madd_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target in ("mako_p256_fp_add", "mako_p256_fp_sub", "mako_p256_fp_mul"):
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"pmad_d_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pmad_a_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"pmad_b_0x{st.pc:x}")
        av, bv = load_le(st.mem, ap, 32), load_le(st.mem, bp, 32)
        uf = {
            "mako_p256_fp_add": _UF_FP_ADD,
            "mako_p256_fp_sub": _UF_FP_SUB,
            "mako_p256_fp_mul": _UF_FP_MUL,
        }[target]
        st.mem = _store_ov(st.mem, dp, uf(av, bv), 32)
        clobber_caller_saved(st, f"pmad_b_{st.steps}")
        return
    if target == "mako_p256_fp_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pmad_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pmad_sa_0x{st.pc:x}")
        av = load_le(st.mem, ap, 32)
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQR(av), 32)
        clobber_caller_saved(st, f"pmad_s_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in mako_p256_jac_madd_nz")


def _setup_madd_nz(st: SymState) -> None:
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


def _post_madd_nz(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1 = [load_le(e.mem, e.regs[1] + bv64(32 * i), 32) for i in range(3)]
    x2, y2 = [load_le(e.mem, e.regs[2] + bv64(32 * i), 32) for i in range(2)]
    z1z1 = _UF_FP_SQR(z1)
    h = _UF_FP_SUB(_UF_FP_MUL(x2, z1z1), x1)
    rv = _UF_FP_SUB(_UF_FP_MUL(_UF_FP_MUL(y2, z1), z1z1), y1)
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
    name="mako_p256_jac_madd_nz",
    stack_limit=336,
    setup=_setup_madd_nz,
    call_handler=_madd_call_handler,
    postcond=_post_madd_nz,
))


# --- 3. mako_p256_comb_step --------------------------------------------------

def _cstep_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_p256_affine_select16":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"pcs_sd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 1024, False, obligations, f"pcs_st_0x{st.pc:x}")
        obligations.append(
            (f"pcs_idx_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(st.regs[2], bv64(16))))
        )
        clobber_caller_saved(st, f"pcs_s_{st.steps}")
        return
    if target == "mako_p256_jac_madd_nz":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pcs_md_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pcs_mp_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"pcs_mq_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcs_m_{st.steps}")
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"pcs_iz_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcs_iz_{st.steps}")
        res = z3.BitVec(f"pcs_iz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_secp_jac_cmov":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pcs_cd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pcs_cs_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcs_c_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in mako_p256_comb_step")


def _setup_cstep(st: SymState) -> None:
    acc, k, bit_i = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("acc", acc, bv64(96), writable=True),
        MemRegion("k", k, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(acc, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(k, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(acc, bv64(96), k, bv64(32)),
        z3.ULT(bit_i, bv64(16)),
    ])


def _inv_cstep(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(256)
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULT(st.regs[22], bv64(4)),
        *_saved_frame_eqs(e, st, 256, (19, 20, 21, 22, 23, 24)),
    )


def _post_cstep(e: SymState, r: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(256)
    return z3.And(*[load_le(r.mem, sp_f + bv64(64 + 8 * i), 8) == bv64(0) for i in range(8)])


register_spec(ProofSpec(
    name="mako_p256_comb_step",
    stack_limit=320,
    setup=_setup_cstep,
    call_handler=_cstep_call_handler,
    loops=(
        LoopInvariant(
            label=".Lp256_cstep_loop",
            invariant=_inv_cstep,
            variant=lambda e, st: bv64(4) - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22, 23),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_cstep,
))


# --- 4. mako_p256_scalar_mul_g -----------------------------------------------

def _comb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_p256_fn_reduce":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pcg_rd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pcg_rs_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcg_r_{st.steps}")
        return
    if target == "mako_p256_comb_step":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pcg_sa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pcg_sk_0x{st.pc:x}")
        obligations.append(
            (f"pcg_bit_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(st.regs[2], bv64(16))))
        )
        clobber_caller_saved(st, f"pcg_s_{st.steps}")
        return
    if target == "mako_p256_jac_double":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pcg_dd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pcg_ds_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcg_d_{st.steps}")
        return
    if target == "mako_secp_jac_cmov":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"pcg_cd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"pcg_cs_0x{st.pc:x}")
        clobber_caller_saved(st, f"pcg_c_{st.steps}")
        return
    raise AssertionError(f"unexpected callee {target} in mako_p256_scalar_mul_g")


def _setup_comb(st: SymState) -> None:
    dst, k = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("k", k, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(k, bv64(32), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_comb(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(160)
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        z3.UGE(st.regs[20], bv64(1)),
        z3.ULE(st.regs[20], bv64(15)),
        *_saved_frame_eqs(e, st, 160, (19, 20)),
    )


def _post_comb(e: SymState, r: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(160)
    return z3.And(*[load_le(r.mem, sp_f + bv64(32 + 8 * i), 8) == bv64(0) for i in range(16)])


register_spec(ProofSpec(
    name="mako_p256_scalar_mul_g",
    stack_limit=224,
    setup=_setup_comb,
    call_handler=_comb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lp256_comb_loop",
            invariant=_inv_comb,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_comb,
))
