"""Formal Z3 verification specs for src/common/crypto/ed25519_comb.S.

Covers all 4 compiled functions of the constant-time 4-table 4-bit Lim-Lee Comb:
  - mako_ed25519_precomp_select16    (exact constant-time tbl[idx] lookup, 0-frame)
  - mako_ed25519_point_madd          (exact madd-2008-hwcd-3 algebra + temp zeroization)
  - mako_ed25519_comb_step           (4-table chunk step: idx<16, rodata bounds, termination)
  - mako_ed25519_scalar_mul_base_comb (16-round comb loop: bounds, bit_j<16, termination)
"""
from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import SymState, MemRegion, bv64, load_le, store_le, check_mem_access
from spec_api import (
    ProofSpec,
    LoopInvariant,
    register_spec,
    clobber_caller_saved,
)

BV256 = z3.BitVecSort(256)

_UF_FE_ADD = z3.Function("edc_fe_add", BV256, BV256, BV256)
_UF_FE_SUB = z3.Function("edc_fe_sub", BV256, BV256, BV256)
_UF_FE_MUL = z3.Function("edc_fe_mul", BV256, BV256, BV256)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + la, a),
        z3.UGE(b + lb, b),
        z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a)),
    )


def _disjoint_or_eq(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(a == b, _disjoint(a, la, b, lb))


def _load_u256(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, addr + bv64(8 * i), 8) for i in (3, 2, 1, 0)])


def _store_u256(mem, addr: z3.BitVecRef, val: z3.BitVecRef):
    for i in range(4):
        mem = store_le(mem, addr + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, val), 8)
    return mem


def _load_pt(mem, addr: z3.BitVecRef) -> Tuple[z3.BitVecRef, ...]:
    return tuple(_load_u256(mem, addr + bv64(32 * i)) for i in range(4))


def _load_precomp(mem, addr: z3.BitVecRef) -> Tuple[z3.BitVecRef, ...]:
    return tuple(_load_u256(mem, addr + bv64(32 * i)) for i in range(3))


def _saved_frame(mem, sp_f: z3.BitVecRef, e: SymState, regs: Tuple[int, ...]) -> List[z3.BoolRef]:
    conds = [
        load_le(mem, sp_f, 8) == e.regs[29],
        load_le(mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        conds.append(load_le(mem, sp_f + bv64(16 + 8 * idx), 8) == e.regs[r])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_ed25519_precomp_select16
# ---------------------------------------------------------------------------
def _setup_select16(st: SymState) -> None:
    dst, tbl, idx = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(96), writable=True),
        MemRegion("tbl", tbl, bv64(1536), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(dst, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint(tbl, bv64(1536), stack_lo, bv64(st.stack_limit)),
        _disjoint(dst, bv64(96), tbl, bv64(1536)),
        z3.ULT(idx, bv64(16)),
    ])


def _post_select16(e: SymState, r: SymState) -> z3.BoolRef:
    dst, tbl0, idx = e.regs[0], e.regs[1], e.regs[2]
    out = [load_le(r.mem, dst + bv64(8 * k), 8) for k in range(12)]
    cases = []
    for j in range(16):
        entry = [load_le(e.mem, tbl0 + bv64(96 * j + 8 * k), 8) for k in range(12)]
        cases.append(z3.Implies(idx == bv64(j), z3.And(*[out[k] == entry[k] for k in range(12)])))
    return z3.And(*cases)


register_spec(ProofSpec(
    name="mako_ed25519_precomp_select16",
    setup=_setup_select16,
    postcond=_post_select16,
))


# ---------------------------------------------------------------------------
# 2. mako_ed25519_point_madd
# ---------------------------------------------------------------------------
def _madd_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_fe25519_add", "mako_fe25519_sub", "mako_fe25519_mul"):
        d, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 32, True, obligations, f"madd_d_{st.steps}")
        check_mem_access(st, a, 32, False, obligations, f"madd_a_{st.steps}")
        check_mem_access(st, b, 32, False, obligations, f"madd_b_{st.steps}")
        uf = {
            "mako_fe25519_add": _UF_FE_ADD,
            "mako_fe25519_sub": _UF_FE_SUB,
            "mako_fe25519_mul": _UF_FE_MUL,
        }[target]
        res = uf(_load_u256(st.mem, a), _load_u256(st.mem, b))
        st.mem = _store_u256(st.mem, d, res)
        clobber_caller_saved(st, f"madd_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        ptr, n = st.regs[0], st.regs[1]
        n_int = n.as_long() if z3.is_bv_value(n) else 0
        assert n_int > 0 and n_int % 8 == 0
        check_mem_access(st, ptr, n_int, True, obligations, f"zb_{st.steps}")
        for off in range(0, n_int, 8):
            st.mem = store_le(st.mem, ptr + bv64(off), bv64(0), 8)
        clobber_caller_saved(st, f"zb_{st.steps}")
        return
    raise AssertionError(f"Unhandled call target in crypto_ed25519_comb_spec: {target}")


def _setup_pt_madd(st: SymState) -> None:
    d, p1, p2 = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("P1", p1, bv64(128), writable=False),
        MemRegion("P2", p2, bv64(96), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(p1, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(p2, bv64(96), stack_lo, bv64(st.stack_limit)),
        _disjoint_or_eq(d, bv64(128), p1, bv64(128)),
        _disjoint(d, bv64(128), p2, bv64(96)),
    ])


def _post_pt_madd(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1, t1 = _load_pt(e.mem, e.regs[1])
    ypx2, ymx2, t2d2 = _load_precomp(e.mem, e.regs[2])
    a = _UF_FE_MUL(_UF_FE_SUB(y1, x1), ymx2)
    b = _UF_FE_MUL(_UF_FE_ADD(y1, x1), ypx2)
    c = _UF_FE_MUL(t1, t2d2)
    d = _UF_FE_ADD(z1, z1)
    ee = _UF_FE_SUB(b, a)
    ff = _UF_FE_SUB(d, c)
    gg = _UF_FE_ADD(d, c)
    hh = _UF_FE_ADD(b, a)
    out = _load_pt(r.mem, e.regs[0])
    sp_f = e.sp - bv64(240)
    return z3.And(
        out[0] == _UF_FE_MUL(ee, ff),
        out[1] == _UF_FE_MUL(gg, hh),
        out[2] == _UF_FE_MUL(ff, gg),
        out[3] == _UF_FE_MUL(ee, hh),
        *[load_le(r.mem, sp_f + bv64(48 + 8 * i), 8) == bv64(0) for i in range(24)],
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_madd",
    stack_limit=256,
    setup=_setup_pt_madd,
    call_handler=_madd_call_handler,
    postcond=_post_pt_madd,
))


# ---------------------------------------------------------------------------
# 3 & 4. Loop flow handler for mako_ed25519_comb_step & scalar_mul_base_comb
# ---------------------------------------------------------------------------
def _comb_loop_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_ed25519_precomp_select16":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"sel_d_{st.steps}")
        check_mem_access(st, st.regs[1], 1536, False, obligations, f"sel_t_{st.steps}")
        obligations.append(
            (f"sel_idx_lt16_{st.steps}", z3.Implies(pcond, z3.ULT(st.regs[2], bv64(16))))
        )
    elif target == "mako_ed25519_point_madd":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"cm_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cm_p1_{st.steps}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"cm_p2_{st.steps}")
    elif target == "mako_ed25519_comb_step":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"cs_a_{st.steps}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cs_s_{st.steps}")
        obligations.append(
            (f"cs_j_lt16_{st.steps}", z3.Implies(pcond, z3.ULT(st.regs[2], bv64(16))))
        )
    elif target == "mako_ed25519_point_identity":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"id_{st.steps}")
    elif target == "mako_ed25519_point_double":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"dbl_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"dbl_p_{st.steps}")
    elif target == "mako_ed25519_point_cmov":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"cmv_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cmv_s_{st.steps}")
    elif target == "mako_sha256_zero_bytes":
        n_int = st.regs[1].as_long() if z3.is_bv_value(st.regs[1]) else 0
        assert n_int > 0
        check_mem_access(st, st.regs[0], n_int, True, obligations, f"zb_{st.steps}")
    else:
        raise AssertionError(f"Unhandled comb loop call: {target}")
    clobber_caller_saved(st, f"cl_{st.steps}")


def _setup_comb_step(st: SymState) -> None:
    acc, s, bit_j = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("acc", acc, bv64(128), writable=True),
        MemRegion("s", s, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(acc, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(s, bv64(32), stack_lo, bv64(st.stack_limit)),
        z3.ULT(bit_j, bv64(16)),
    ])


def _inv_comb_step(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(144)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULT(st.regs[22], bv64(4)),
        *_saved_frame(st.mem, sp_f, e, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_ed25519_comb_step",
    stack_limit=160,
    setup=_setup_comb_step,
    call_handler=_comb_loop_call_handler,
    loops=[LoopInvariant(
        label=".Led_comb_t_loop",
        invariant=_inv_comb_step,
        variant=lambda _e, st: bv64(4) - st.regs[22],
        havoc_regs=tuple(range(19)) + (22,),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, _r: z3.BoolVal(True),
))


def _setup_smul_base_comb(st: SymState) -> None:
    d, s = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("s", s, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(s, bv64(32), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_smul_base_comb(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(176)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.UGT(st.regs[21], bv64(0)),
        z3.ULE(st.regs[21], bv64(16)),
        *_saved_frame(st.mem, sp_f, e, (19, 20, 21)),
    )


register_spec(ProofSpec(
    name="mako_ed25519_scalar_mul_base_comb",
    stack_limit=192,
    setup=_setup_smul_base_comb,
    call_handler=_comb_loop_call_handler,
    loops=[LoopInvariant(
        label=".Led_comb_j_loop",
        invariant=_inv_smul_base_comb,
        variant=lambda _e, st: st.regs[21],
        havoc_regs=tuple(range(19)) + (21,),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, _r: z3.BoolVal(True),
))
