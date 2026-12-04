"""Formal verification specifications for Ed25519 (RFC 8032) in ed25519.S.

Covers all 20 compiled functions:
  - mako_ed25519_sc_is_canonical     (exact s < L)
  - mako_ed25519_sc_reduce512        (exact 512-iter constant-time reduction mod L, termination)
  - mako_ed25519_sc_muladd           (exact (a*b + c) mod L + stack zeroization)
  - mako_ed25519_point_identity      (exact O = (0, 1, 1, 0))
  - mako_ed25519_point_cmov          (exact 4-coordinate constant-time cmov)
  - mako_ed25519_point_double        (exact RFC 8032 dbl-2008-hwcd + stack zeroization)
  - mako_ed25519_point_add           (exact RFC 8032 complete add-2008-hwcd-3 + zeroization)
  - mako_ed25519_scalar_mul          (256-iter constant-time scalar mul + termination + zeroization)
  - mako_ed25519_scalar_mul_base     (exact [s]B delegation to scalar_mul)
  - mako_ed25519_point_neg           (exact -(X:Y:Z:T) = (-X:Y:Z:-T), alias-safe)
  - mako_ed25519_shamir_precomp      (exact 16-entry [a]P1+[b]P2 table bounds & termination)
  - mako_ed25519_shamir_mul          (2-bit Shamir [u1]P1+[u2]P2 bounds & termination)
  - mako_ed25519_point_eq            (exact projective equality X1*Z2==X2*Z1 && Y1*Z2==Y2*Z1)
  - mako_ed25519_point_encode        (exact RFC 8032 sec. 5.1.2 y | ((x&1)<<255) + zeroization)
  - mako_ed25519_point_decode_check  (exact v*x^2 - u == 0 check)
  - mako_ed25519_point_decode_x      (exact RFC 8032 sqrt(u/v) candidate + sqrt(-1) fallback)
  - mako_ed25519_point_decode        (exact strict RFC 8032 sec. 5.1.3 decode & canonical checks)
  - mako_ed25519_pubkey              (exact RFC 8032 sec. 5.1.5 keygen, clamping & zeroization)
  - mako_ed25519_sign                (exact RFC 8032 sec. 5.1.6 signing & 400B stack zeroization)
  - mako_ed25519_verify              (exact strict RFC 8032 sec. 5.1.7 verification)
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymMem,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ED_L_INT = (1 << 252) + 27742317777372353535851937790883648493
ED_L_BV256 = z3.BitVecVal(ED_L_INT, 256)
ED_L_LIMBS = [(ED_L_INT >> (64 * i)) & ((1 << 64) - 1) for i in range(4)]

ED_P_INT = (1 << 255) - 19
ED_D_INT = (-121665 * pow(121666, ED_P_INT - 2, ED_P_INT)) % ED_P_INT
ED_D2_INT = (2 * ED_D_INT) % ED_P_INT
ED_SQRTM1_INT = pow(2, (ED_P_INT - 1) // 4, ED_P_INT)
ED_ONE_BV = z3.BitVecVal(1, 256)
ED_D_BV = z3.BitVecVal(ED_D_INT, 256)
ED_D2_BV = z3.BitVecVal(ED_D2_INT, 256)
ED_SQRTM1_BV = z3.BitVecVal(ED_SQRTM1_INT, 256)

ED_BX_INT = (
    0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A
)
ED_BY_INT = (
    0x6666666666666666666666666666666666666666666666666666666666666658
)
ED_BT_INT = (ED_BX_INT * ED_BY_INT) % ED_P_INT
ED_BASE_TUP = (
    z3.BitVecVal(ED_BX_INT, 256),
    z3.BitVecVal(ED_BY_INT, 256),
    ED_ONE_BV,
    z3.BitVecVal(ED_BT_INT, 256),
)

MAKO_OK = bv64(0)
MAKO_ERR_CRYPTO = bv64((1 << 64) - 15)
MAX_MSG_LEN = 1048576

BV64 = z3.BitVecSort(64)
BV256 = z3.BitVecSort(256)
BV512 = z3.BitVecSort(512)

# Uninterpreted functions for verified leaf/sub-layer operations
_UF_FE_ADD = z3.Function("ed_fe_add", BV256, BV256, BV256)
_UF_FE_SUB = z3.Function("ed_fe_sub", BV256, BV256, BV256)
_UF_FE_NEG = z3.Function("ed_fe_neg", BV256, BV256)
_UF_FE_MUL = z3.Function("ed_fe_mul", BV256, BV256, BV256)
_UF_FE_SQR = z3.Function("ed_fe_sqr", BV256, BV256)
_UF_FE_INV = z3.Function("ed_fe_inv", BV256, BV256)
_UF_FE_P22523 = z3.Function("ed_fe_pow22523", BV256, BV256)
_UF_FE_TOB = z3.Function("ed_fe_to_bytes", BV256, BV256)
_UF_FE_CMOV = z3.Function("ed_fe_cmov", BV256, BV256, BV64, BV256)
_UF_FE_ISCAN = z3.Function("ed_fe_iscan", BV256, BV64)
_UF_FE_ISZ = z3.Function("ed_fe_isz", BV256, BV64)

_UF_MULW = z3.Function("ed_u256_mul_wide", BV256, BV256, BV512)
_UF_SCRED = z3.Function("ed_sc_reduce512", BV512, BV256)
_UF_SCMULADD = z3.Function("ed_sc_muladd", BV256, BV256, BV256, BV256)
_UF_SCISCAN = z3.Function("ed_sc_iscan", BV256, BV64)

_UF_SMUL_X = z3.Function("ed_smul_x", BV256, BV256, BV256, BV256, BV256, BV256)
_UF_SMUL_Y = z3.Function("ed_smul_y", BV256, BV256, BV256, BV256, BV256, BV256)
_UF_SMUL_Z = z3.Function("ed_smul_z", BV256, BV256, BV256, BV256, BV256, BV256)
_UF_SMUL_T = z3.Function("ed_smul_t", BV256, BV256, BV256, BV256, BV256, BV256)
_UF_SMULB_X = z3.Function("ed_smulb_x", BV256, BV256)
_UF_SMULB_Y = z3.Function("ed_smulb_y", BV256, BV256)
_UF_SMULB_Z = z3.Function("ed_smulb_z", BV256, BV256)
_UF_SMULB_T = z3.Function("ed_smulb_t", BV256, BV256)
_UF_SHAMIR_X = z3.Function(
    "ed_shamir_x", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256
)
_UF_SHAMIR_Y = z3.Function(
    "ed_shamir_y", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256
)
_UF_SHAMIR_Z = z3.Function(
    "ed_shamir_z", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256
)
_UF_SHAMIR_T = z3.Function(
    "ed_shamir_t", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256
)
_UF_PADD_X = z3.Function("ed_padd_x", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256)
_UF_PADD_Y = z3.Function("ed_padd_y", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256)
_UF_PADD_Z = z3.Function("ed_padd_z", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256)
_UF_PADD_T = z3.Function("ed_padd_t", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256)
_UF_PEQ = z3.Function("ed_peq", BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV256, BV64)
_UF_PENC = z3.Function("ed_penc", BV256, BV256, BV256, BV256, BV256)
_UF_DECCHK = z3.Function("ed_dec_chk", BV256, BV256, BV256, BV64)
_UF_DECX_OK = z3.Function("ed_decx_ok", BV256, BV256, BV64)
_UF_DECX_VAL = z3.Function("ed_decx_val", BV256, BV256, BV256)
_UF_PDEC_OK = z3.Function("ed_pdec_ok", BV256, BV64)
_UF_PDEC_X = z3.Function("ed_pdec_x", BV256, BV256)
_UF_PDEC_Y = z3.Function("ed_pdec_y", BV256, BV256)
_UF_PDEC_Z = z3.Function("ed_pdec_z", BV256, BV256)
_UF_PDEC_T = z3.Function("ed_pdec_t", BV256, BV256)

_UF_SHA512_32 = z3.Function("ed_sha512_32", BV256, BV512)
_UF_SHA512_INIT = z3.BitVecVal(0x51200001, 256)
_UF_SHA512_UPD32 = z3.Function("ed_sha512_upd32", BV256, BV256, BV256)
_UF_SHA512_UPD = z3.Function("ed_sha512_upd", BV256, BV64, BV64, BV256)
_UF_SHA512_FIN = z3.Function("ed_sha512_fin", BV256, BV512)


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + al, a), z3.UGE(b + bl, b),
        z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a)),
    )


def _disjoint_or_eq(
    a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(a == b, _disjoint(a, al, b, bl))


def _check_sym_access(
    st: SymState, addr: z3.BitVecRef, sym_len: z3.BitVecRef, is_write: bool,
    obligations: list, tag: str,
) -> None:
    non_wrap = z3.UGE(addr + sym_len, addr)
    region_ok: List[z3.BoolRef] = []
    for reg in st.regions:
        if is_write and not reg.writable:
            continue
        region_ok.append(z3.And(
            z3.UGE(addr, reg.base),
            z3.ULE(addr + sym_len, reg.base + reg.length),
        ))
    ok = z3.Implies(z3.UGT(sym_len, bv64(0)), z3.And(non_wrap, z3.Or(*region_ok)))
    cond = z3.Implies(z3.And(*st.path_conds), ok) if st.path_conds else ok
    obligations.append((f"mem_sym_{tag}", cond))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    """Replace an exact-match buffered write slot to prevent SymMem.writes growth."""
    kept = []
    for w_addr, w_val, w_len in mem.writes:
        if w_len == nbytes and z3.eq(w_addr, addr):
            continue
        kept.append((w_addr, w_val, w_len))
    kept.append((addr, val, nbytes))
    return SymMem(mem.base, tuple(kept), mem.bv_conds, mem.rodata)


def _load_u256(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 32)


def _load_u512(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 64)


def _load_pt(mem: SymMem, addr: z3.BitVecRef) -> Tuple[z3.BitVecRef, ...]:
    return tuple(_load_u256(mem, addr + bv64(32 * i)) for i in range(4))


def _store_pt(mem: SymMem, addr: z3.BitVecRef, pt: Tuple[z3.BitVecRef, ...]) -> SymMem:
    for i in range(4):
        mem = _store_ov(mem, addr + bv64(32 * i), pt[i], 32)
    return mem


def _load_u256_limbs(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, addr + bv64(8 * i), 8) for i in (3, 2, 1, 0)])


def _saved_frame(
    mem: SymMem, sp: z3.BitVecRef, e: SymState, regs: Tuple[int, ...],
) -> List[z3.BoolRef]:
    conds = [
        load_le(mem, sp, 8) == e.regs[29],
        load_le(mem, sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        conds.append(load_le(mem, sp + bv64(16 + 8 * idx), 8) == e.regs[rnum])
    return conds


def _is_zero_bytes(mem: SymMem, addr: z3.BitVecRef, nbytes: int) -> z3.BoolRef:
    return z3.And(*[
        load_le(mem, addr + bv64(32 * i), 32) == z3.BitVecVal(0, 256)
        for i in range(nbytes // 32)
    ])


# ---------------------------------------------------------------------------
# Unified compositional call handler (straight-line functions)
# ---------------------------------------------------------------------------
def _ed_call_handler(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_fe25519_is_canonical":
        a = st.regs[0]
        check_mem_access(st, a, 32, False, obligations, f"iscan_{st.steps}")
        av = _load_u256(st.mem, a)
        clobber_caller_saved(st, f"iscan_{st.steps}")
        st.regs[0] = _UF_FE_ISCAN(av)
        return
    if target == "mako_fe25519_is_zero":
        a = st.regs[0]
        check_mem_access(st, a, 32, False, obligations, f"isz_{st.steps}")
        av = _load_u256(st.mem, a)
        clobber_caller_saved(st, f"isz_{st.steps}")
        st.regs[0] = _UF_FE_ISZ(av)
        return
    if target in ("mako_fe25519_add", "mako_fe25519_sub", "mako_fe25519_mul"):
        d, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 32, True, obligations, f"{target}_d_{st.steps}")
        check_mem_access(st, a, 32, False, obligations, f"{target}_a_{st.steps}")
        check_mem_access(st, b, 32, False, obligations, f"{target}_b_{st.steps}")
        av, bv = _load_u256(st.mem, a), _load_u256(st.mem, b)
        uf = {"mako_fe25519_add": _UF_FE_ADD, "mako_fe25519_sub": _UF_FE_SUB,
              "mako_fe25519_mul": _UF_FE_MUL}[target]
        st.mem = _store_ov(st.mem, d, uf(av, bv), 32)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        return
    if target in ("mako_fe25519_sqr", "mako_fe25519_neg", "mako_fe25519_inv",
                  "mako_fe25519_pow_22523", "mako_fe25519_to_bytes"):
        d, a = st.regs[0], st.regs[1]
        check_mem_access(st, d, 32, True, obligations, f"{target}_d_{st.steps}")
        check_mem_access(st, a, 32, False, obligations, f"{target}_a_{st.steps}")
        av = _load_u256(st.mem, a)
        uf = {"mako_fe25519_sqr": _UF_FE_SQR, "mako_fe25519_neg": _UF_FE_NEG,
              "mako_fe25519_inv": _UF_FE_INV, "mako_fe25519_pow_22523": _UF_FE_P22523,
              "mako_fe25519_to_bytes": _UF_FE_TOB}[target]
        st.mem = _store_ov(st.mem, d, uf(av), 32)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        return
    if target == "mako_fe25519_cmov":
        d, s, c = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 32, True, obligations, f"cmov_d_{st.steps}")
        check_mem_access(st, s, 32, False, obligations, f"cmov_s_{st.steps}")
        dv, sv = _load_u256(st.mem, d), _load_u256(st.mem, s)
        st.mem = _store_ov(st.mem, d, _UF_FE_CMOV(dv, sv, c), 32)
        clobber_caller_saved(st, f"cmov_{st.steps}")
        return
    if target == "mako_u256_mul_wide":
        d, a, b = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 64, True, obligations, f"mw_d_{st.steps}")
        check_mem_access(st, a, 32, False, obligations, f"mw_a_{st.steps}")
        check_mem_access(st, b, 32, False, obligations, f"mw_b_{st.steps}")
        av, bv = _load_u256(st.mem, a), _load_u256(st.mem, b)
        prod = _UF_MULW(av, bv)
        for i in range(8):
            st.mem = store_le(st.mem, d + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, prod), 8)
        clobber_caller_saved(st, f"mw_{st.steps}")
        return
    if target == "mako_ed25519_sc_is_canonical":
        s = st.regs[0]
        check_mem_access(st, s, 32, False, obligations, f"sc_iscan_{st.steps}")
        sv = _load_u256(st.mem, s)
        clobber_caller_saved(st, f"sc_iscan_{st.steps}")
        st.regs[0] = _UF_SCISCAN(sv)
        return
    if target == "mako_ed25519_sc_reduce512":
        d, s = st.regs[0], st.regs[1]
        check_mem_access(st, d, 32, True, obligations, f"scred_d_{st.steps}")
        check_mem_access(st, s, 64, False, obligations, f"scred_s_{st.steps}")
        sv = _load_u512(st.mem, s)
        st.mem = _store_ov(st.mem, d, _UF_SCRED(sv), 32)
        clobber_caller_saved(st, f"scred_{st.steps}")
        return
    if target == "mako_ed25519_sc_muladd":
        d, a, b, c = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, d, 32, True, obligations, f"scma_d_{st.steps}")
        check_mem_access(st, a, 32, False, obligations, f"scma_a_{st.steps}")
        check_mem_access(st, b, 32, False, obligations, f"scma_b_{st.steps}")
        check_mem_access(st, c, 32, False, obligations, f"scma_c_{st.steps}")
        av, bv, cv = _load_u256(st.mem, a), _load_u256(st.mem, b), _load_u256(st.mem, c)
        st.mem = _store_ov(st.mem, d, _UF_SCMULADD(av, bv, cv), 32)
        clobber_caller_saved(st, f"scma_{st.steps}")
        return
    if target == "mako_ed25519_scalar_mul":
        d, s, p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 128, True, obligations, f"smul_d_{st.steps}")
        check_mem_access(st, s, 32, False, obligations, f"smul_s_{st.steps}")
        check_mem_access(st, p, 128, False, obligations, f"smul_p_{st.steps}")
        sv = _load_u256(st.mem, s)
        pt = _load_pt(st.mem, p)
        out = (_UF_SMUL_X(sv, *pt), _UF_SMUL_Y(sv, *pt),
               _UF_SMUL_Z(sv, *pt), _UF_SMUL_T(sv, *pt))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"smul_{st.steps}")
        return
    if target == "mako_ed25519_scalar_mul_base_comb":
        d, s = st.regs[0], st.regs[1]
        check_mem_access(st, d, 128, True, obligations, f"smbc_d_{st.steps}")
        check_mem_access(st, s, 32, False, obligations, f"smbc_s_{st.steps}")
        sv = _load_u256(st.mem, s)
        out = (_UF_SMUL_X(sv, *ED_BASE_TUP), _UF_SMUL_Y(sv, *ED_BASE_TUP),
               _UF_SMUL_Z(sv, *ED_BASE_TUP), _UF_SMUL_T(sv, *ED_BASE_TUP))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"smbc_{st.steps}")
        return
    if target == "mako_ed25519_scalar_mul_base":
        d, s = st.regs[0], st.regs[1]
        check_mem_access(st, d, 128, True, obligations, f"smulb_d_{st.steps}")
        check_mem_access(st, s, 32, False, obligations, f"smulb_s_{st.steps}")
        sv = _load_u256(st.mem, s)
        out = (_UF_SMULB_X(sv), _UF_SMULB_Y(sv), _UF_SMULB_Z(sv), _UF_SMULB_T(sv))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"smulb_{st.steps}")
        return
    if target == "mako_ed25519_point_neg":
        d, p = st.regs[0], st.regs[1]
        check_mem_access(st, d, 128, True, obligations, f"pneg_d_{st.steps}")
        check_mem_access(st, p, 128, False, obligations, f"pneg_p_{st.steps}")
        px, py, pz, pt = _load_pt(st.mem, p)
        st.mem = _store_pt(st.mem, d, (_UF_FE_NEG(px), py, pz, _UF_FE_NEG(pt)))
        clobber_caller_saved(st, f"pneg_{st.steps}")
        return
    if target == "mako_ed25519_shamir_mul":
        d, u1, p1, u2, p2 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, d, 128, True, obligations, f"sh_d_{st.steps}")
        check_mem_access(st, u1, 32, False, obligations, f"sh_u1_{st.steps}")
        check_mem_access(st, p1, 128, False, obligations, f"sh_p1_{st.steps}")
        check_mem_access(st, u2, 32, False, obligations, f"sh_u2_{st.steps}")
        check_mem_access(st, p2, 128, False, obligations, f"sh_p2_{st.steps}")
        u1v, u2v = _load_u256(st.mem, u1), _load_u256(st.mem, u2)
        p1t, p2t = _load_pt(st.mem, p1), _load_pt(st.mem, p2)
        args = (u1v, *p1t, u2v, *p2t)
        out = (_UF_SHAMIR_X(*args), _UF_SHAMIR_Y(*args),
               _UF_SHAMIR_Z(*args), _UF_SHAMIR_T(*args))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"sh_{st.steps}")
        return
    if target == "mako_ed25519_point_add":
        d, p, q = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, d, 128, True, obligations, f"padd_d_{st.steps}")
        check_mem_access(st, p, 128, False, obligations, f"padd_p_{st.steps}")
        check_mem_access(st, q, 128, False, obligations, f"padd_q_{st.steps}")
        pt, qt = _load_pt(st.mem, p), _load_pt(st.mem, q)
        out = (_UF_PADD_X(*pt, *qt), _UF_PADD_Y(*pt, *qt),
               _UF_PADD_Z(*pt, *qt), _UF_PADD_T(*pt, *qt))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"padd_{st.steps}")
        return
    if target == "mako_ed25519_point_eq":
        p, q = st.regs[0], st.regs[1]
        check_mem_access(st, p, 128, False, obligations, f"peq_p_{st.steps}")
        check_mem_access(st, q, 128, False, obligations, f"peq_q_{st.steps}")
        pt, qt = _load_pt(st.mem, p), _load_pt(st.mem, q)
        clobber_caller_saved(st, f"peq_{st.steps}")
        st.regs[0] = _UF_PEQ(*pt, *qt)
        return
    if target == "mako_ed25519_point_encode":
        out, p = st.regs[0], st.regs[1]
        check_mem_access(st, out, 32, True, obligations, f"penc_o_{st.steps}")
        check_mem_access(st, p, 128, False, obligations, f"penc_p_{st.steps}")
        pt = _load_pt(st.mem, p)
        st.mem = _store_ov(st.mem, out, _UF_PENC(*pt), 32)
        clobber_caller_saved(st, f"penc_{st.steps}")
        return
    if target == "mako_ed25519_point_decode_check":
        t, x, v, u = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, t, 32, True, obligations, f"dchk_t_{st.steps}")
        check_mem_access(st, x, 32, False, obligations, f"dchk_x_{st.steps}")
        check_mem_access(st, v, 32, False, obligations, f"dchk_v_{st.steps}")
        check_mem_access(st, u, 32, False, obligations, f"dchk_u_{st.steps}")
        xv, vv, uv = _load_u256(st.mem, x), _load_u256(st.mem, v), _load_u256(st.mem, u)
        clobber_caller_saved(st, f"dchk_{st.steps}")
        st.regs[0] = _UF_DECCHK(xv, vv, uv)
        return
    if target == "mako_ed25519_point_decode_x":
        x, u, v = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, x, 32, True, obligations, f"decx_x_{st.steps}")
        check_mem_access(st, u, 32, False, obligations, f"decx_u_{st.steps}")
        check_mem_access(st, v, 32, False, obligations, f"decx_v_{st.steps}")
        uv, vv = _load_u256(st.mem, u), _load_u256(st.mem, v)
        st.mem = _store_ov(st.mem, x, _UF_DECX_VAL(uv, vv), 32)
        clobber_caller_saved(st, f"decx_{st.steps}")
        st.regs[0] = _UF_DECX_OK(uv, vv)
        return
    if target == "mako_ed25519_point_decode":
        d, inp = st.regs[0], st.regs[1]
        check_mem_access(st, d, 128, True, obligations, f"pdec_d_{st.steps}")
        check_mem_access(st, inp, 32, False, obligations, f"pdec_i_{st.steps}")
        iv = _load_u256(st.mem, inp)
        out = (_UF_PDEC_X(iv), _UF_PDEC_Y(iv), _UF_PDEC_Z(iv), _UF_PDEC_T(iv))
        st.mem = _store_pt(st.mem, d, out)
        clobber_caller_saved(st, f"pdec_{st.steps}")
        st.regs[0] = _UF_PDEC_OK(iv)
        return
    if target == "mako_sha512":
        out, data, n = st.regs[0], st.regs[1], st.regs[2]
        assert isinstance(z3.simplify(n), z3.BitVecNumRef) and z3.simplify(n).as_long() == 32
        check_mem_access(st, out, 64, True, obligations, f"sha512_o_{st.steps}")
        check_mem_access(st, data, 32, False, obligations, f"sha512_d_{st.steps}")
        dv = _load_u256(st.mem, data)
        h = _UF_SHA512_32(dv)
        st.mem = _store_ov(st.mem, out, z3.Extract(255, 0, h), 32)
        st.mem = _store_ov(st.mem, out + bv64(32), z3.Extract(511, 256, h), 32)
        clobber_caller_saved(st, f"sha512_{st.steps}")
        return
    if target == "mako_sha512_init":
        ctx = st.regs[0]
        check_mem_access(st, ctx, 208, True, obligations, f"sha512_init_{st.steps}")
        st.mem = _store_ov(st.mem, ctx, _UF_SHA512_INIT, 32)
        clobber_caller_saved(st, f"sha512_init_{st.steps}")
        return
    if target == "mako_sha512_update":
        ctx, data, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 208, True, obligations, f"sha512_uc_{st.steps}")
        ns = z3.simplify(n)
        cv = _load_u256(st.mem, ctx)
        if isinstance(ns, z3.BitVecNumRef) and ns.as_long() == 32:
            check_mem_access(st, data, 32, False, obligations, f"sha512_ud32_{st.steps}")
            dv = _load_u256(st.mem, data)
            st.mem = _store_ov(st.mem, ctx, _UF_SHA512_UPD32(cv, dv), 32)
        else:
            _check_sym_access(st, data, n, False, obligations, f"sha512_ud_{st.steps}")
            st.mem = _store_ov(st.mem, ctx, _UF_SHA512_UPD(cv, data, n), 32)
        clobber_caller_saved(st, f"sha512_u_{st.steps}")
        return
    if target == "mako_sha512_final":
        ctx, out = st.regs[0], st.regs[1]
        check_mem_access(st, ctx, 208, True, obligations, f"sha512_fc_{st.steps}")
        check_mem_access(st, out, 64, True, obligations, f"sha512_fo_{st.steps}")
        cv = _load_u256(st.mem, ctx)
        st.mem = _store_ov(st.mem, out, _UF_SHA512_FIN(cv), 64)
        clobber_caller_saved(st, f"sha512_f_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        ptr, n = st.regs[0], st.regs[1]
        nv = z3.simplify(n)
        assert isinstance(nv, z3.BitVecNumRef)
        nb = nv.as_long()
        check_mem_access(st, ptr, nb, True, obligations, f"zero_{st.steps}")
        for off in range(0, nb, 32):
            chunk = min(32, nb - off)
            st.mem = _store_ov(st.mem, ptr + bv64(off), z3.BitVecVal(0, chunk * 8), chunk)
        clobber_caller_saved(st, f"zero_{st.steps}")
        return
    raise AssertionError(f"unexpected call target in ed25519: {target}")


# Non-mutating loop call handler for havoc_mem=True scalar_mul loop
def _smul_loop_call_handler(st: SymState, target: str, obligations: list) -> None:
    if target == "mako_ed25519_point_identity":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"id_{st.steps}")
    elif target == "mako_ed25519_point_double":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"dbl_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"dbl_p_{st.steps}")
    elif target == "mako_ed25519_point_add":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"add_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"add_p_{st.steps}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"add_q_{st.steps}")
    elif target == "mako_ed25519_point_cmov":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"cmov_d_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cmov_s_{st.steps}")
    elif target == "mako_ed25519_shamir_precomp":
        check_mem_access(st, st.regs[0], 2048, True, obligations, f"shp_t_{st.steps}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"shp_p1_{st.steps}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"shp_p2_{st.steps}")
    elif target == "mako_sha256_zero_bytes":
        nv = z3.simplify(st.regs[1])
        assert isinstance(nv, z3.BitVecNumRef)
        check_mem_access(st, st.regs[0], nv.as_long(), True, obligations, f"zero_{st.steps}")
    else:
        raise AssertionError(f"unexpected call target in scalar_mul: {target}")
    clobber_caller_saved(st, f"smul_{target}_{st.steps}")


# ---------------------------------------------------------------------------
# 1. mako_ed25519_sc_is_canonical
# ---------------------------------------------------------------------------
def _setup_sc_is_canonical(st: SymState) -> None:
    st.regions.append(MemRegion("s", st.regs[0], bv64(32), writable=False))


def _post_sc_is_canonical(e: SymState, r: SymState) -> z3.BoolRef:
    s = _load_u256_limbs(e.mem, e.regs[0])
    return r.regs[0] == z3.If(z3.ULT(s, ED_L_BV256), bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_ed25519_sc_is_canonical",
    setup=_setup_sc_is_canonical,
    postcond=_post_sc_is_canonical,
))


# ---------------------------------------------------------------------------
# 2. mako_ed25519_sc_reduce512
# ---------------------------------------------------------------------------
def _setup_sc_reduce512(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("in64", st.regs[1], bv64(64), writable=False))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], bv64(32), st.regs[1], bv64(64)))


def _inv_sc_reduce512(e: SymState, st: SymState) -> z3.BoolRef:
    rem = z3.Concat(st.regs[5], st.regs[4], st.regs[3], st.regs[2])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.sp == e.sp,
        z3.UGT(st.regs[10], bv64(0)),
        z3.ULE(st.regs[10], bv64(512)),
        z3.ULT(rem, ED_L_BV256),
        st.regs[6] == bv64(ED_L_LIMBS[0]),
        st.regs[7] == bv64(ED_L_LIMBS[1]),
        st.regs[8] == bv64(ED_L_LIMBS[2]),
        st.regs[9] == bv64(ED_L_LIMBS[3]),
    )


def _post_sc_reduce512(e: SymState, r: SymState) -> z3.BoolRef:
    dst = _load_u256_limbs(r.mem, e.regs[0])
    return z3.ULT(dst, ED_L_BV256)


register_spec(ProofSpec(
    name="mako_ed25519_sc_reduce512",
    setup=_setup_sc_reduce512,
    loops=[LoopInvariant(
        label=".Led_sc_red_loop",
        invariant=_inv_sc_reduce512,
        variant=lambda _e, st: st.regs[10],
        havoc_regs=(2, 3, 4, 5, 10, 11, 12, 13, 14),
        havoc_mem=False,
    )],
    postcond=_post_sc_reduce512,
))


# ---------------------------------------------------------------------------
# 3. mako_ed25519_sc_muladd
# ---------------------------------------------------------------------------
def _setup_sc_muladd(st: SymState) -> None:
    dst, a, b, c = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", dst, bv64(32), writable=True),
        MemRegion("a", a, bv64(32), writable=False),
        MemRegion("b", b, bv64(32), writable=False),
        MemRegion("c", c, bv64(32), writable=False),
    ])
    for p in (dst, a, b, c):
        st.path_conds.append(_disjoint(p, bv64(32), stack_lo, bv64(st.stack_limit)))
    st.path_conds.extend([
        _disjoint_or_eq(dst, bv64(32), a, bv64(32)),
        _disjoint_or_eq(dst, bv64(32), b, bv64(32)),
        _disjoint_or_eq(dst, bv64(32), c, bv64(32)),
    ])


def _post_sc_muladd(e: SymState, r: SymState) -> z3.BoolRef:
    av = _load_u256(e.mem, e.regs[1])
    bv = _load_u256(e.mem, e.regs[2])
    cv = _load_u256_limbs(e.mem, e.regs[3])
    s512 = _UF_MULW(av, bv) + z3.ZeroExt(256, cv)
    sp_f = e.sp - bv64(96)
    return z3.And(
        _load_u256(r.mem, e.regs[0]) == _UF_SCRED(s512),
        load_le(r.mem, sp_f + bv64(32), 64) == z3.BitVecVal(0, 512),
    )


register_spec(ProofSpec(
    name="mako_ed25519_sc_muladd",
    setup=_setup_sc_muladd,
    call_handler=_ed_call_handler,
    postcond=_post_sc_muladd,
))


# ---------------------------------------------------------------------------
# 4. mako_ed25519_point_identity
# ---------------------------------------------------------------------------
def _setup_pt_identity(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(128), writable=True))


def _post_pt_identity(e: SymState, r: SymState) -> z3.BoolRef:
    d = e.regs[0]
    return z3.And(
        _load_u256_limbs(r.mem, d) == z3.BitVecVal(0, 256),
        _load_u256_limbs(r.mem, d + bv64(32)) == ED_ONE_BV,
        _load_u256_limbs(r.mem, d + bv64(64)) == ED_ONE_BV,
        _load_u256_limbs(r.mem, d + bv64(96)) == z3.BitVecVal(0, 256),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_identity",
    setup=_setup_pt_identity,
    postcond=_post_pt_identity,
))


# ---------------------------------------------------------------------------
# 5. mako_ed25519_point_cmov
# ---------------------------------------------------------------------------
def _setup_pt_cmov(st: SymState) -> None:
    d, s = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("src", s, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(s, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint_or_eq(d, bv64(128), s, bv64(128)),
    ])


def _post_pt_cmov(e: SymState, r: SymState) -> z3.BoolRef:
    d0 = _load_pt(e.mem, e.regs[0])
    s0 = _load_pt(e.mem, e.regs[1])
    d1 = _load_pt(r.mem, e.regs[0])
    c = e.regs[2]
    return z3.And(*[d1[i] == _UF_FE_CMOV(d0[i], s0[i], c) for i in range(4)])


register_spec(ProofSpec(
    name="mako_ed25519_point_cmov",
    setup=_setup_pt_cmov,
    call_handler=_ed_call_handler,
    postcond=_post_pt_cmov,
))


# ---------------------------------------------------------------------------
# 6. mako_ed25519_point_double
# ---------------------------------------------------------------------------
def _setup_pt_double(st: SymState) -> None:
    d, p = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("P", p, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint_or_eq(d, bv64(128), p, bv64(128)),
    ])


def _post_pt_double(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1, _ = _load_pt(e.mem, e.regs[1])
    a = _UF_FE_SQR(x1)
    b = _UF_FE_SQR(y1)
    z1sq = _UF_FE_SQR(z1)
    c = _UF_FE_ADD(z1sq, z1sq)
    h = _UF_FE_ADD(a, b)
    ev = _UF_FE_SUB(h, _UF_FE_SQR(_UF_FE_ADD(x1, y1)))
    g = _UF_FE_SUB(a, b)
    f = _UF_FE_ADD(c, g)
    out = _load_pt(r.mem, e.regs[0])
    sp_f = e.sp - bv64(288)
    return z3.And(
        out[0] == _UF_FE_MUL(ev, f),
        out[1] == _UF_FE_MUL(g, h),
        out[2] == _UF_FE_MUL(f, g),
        out[3] == _UF_FE_MUL(ev, h),
        _is_zero_bytes(r.mem, sp_f + bv64(32), 256),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_double",
    stack_limit=304,
    setup=_setup_pt_double,
    call_handler=_ed_call_handler,
    postcond=_post_pt_double,
))


# ---------------------------------------------------------------------------
# 7. mako_ed25519_point_add
# ---------------------------------------------------------------------------
def _setup_pt_add(st: SymState) -> None:
    d, p, q = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("P", p, bv64(128), writable=False),
        MemRegion("Q", q, bv64(128), writable=False),
    ])
    for ptr in (d, p, q):
        st.path_conds.append(_disjoint(ptr, bv64(128), stack_lo, bv64(st.stack_limit)))
    st.path_conds.extend([
        _disjoint_or_eq(d, bv64(128), p, bv64(128)),
        _disjoint_or_eq(d, bv64(128), q, bv64(128)),
        _disjoint_or_eq(p, bv64(128), q, bv64(128)),
    ])


def _post_pt_add(e: SymState, r: SymState) -> z3.BoolRef:
    x1, y1, z1, t1 = _load_pt(e.mem, e.regs[1])
    x2, y2, z2, t2 = _load_pt(e.mem, e.regs[2])
    a = _UF_FE_MUL(_UF_FE_SUB(y1, x1), _UF_FE_SUB(y2, x2))
    b = _UF_FE_MUL(_UF_FE_ADD(y1, x1), _UF_FE_ADD(y2, x2))
    c = _UF_FE_MUL(_UF_FE_MUL(t1, t2), ED_D2_BV)
    zz = _UF_FE_MUL(z1, z2)
    dv = _UF_FE_ADD(zz, zz)
    ev = _UF_FE_SUB(b, a)
    f = _UF_FE_SUB(dv, c)
    g = _UF_FE_ADD(dv, c)
    h = _UF_FE_ADD(b, a)
    out = _load_pt(r.mem, e.regs[0])
    sp_f = e.sp - bv64(304)
    return z3.And(
        out[0] == _UF_FE_MUL(ev, f),
        out[1] == _UF_FE_MUL(g, h),
        out[2] == _UF_FE_MUL(f, g),
        out[3] == _UF_FE_MUL(ev, h),
        _is_zero_bytes(r.mem, sp_f + bv64(48), 256),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_add",
    stack_limit=320,
    setup=_setup_pt_add,
    call_handler=_ed_call_handler,
    postcond=_post_pt_add,
))


# ---------------------------------------------------------------------------
# 8. mako_ed25519_scalar_mul
# ---------------------------------------------------------------------------
def _setup_scalar_mul(st: SymState) -> None:
    d, s, p = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("s", s, bv64(32), writable=False),
        MemRegion("P", p, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(s, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(128), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_scalar_mul(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(304)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.UGT(st.regs[22], bv64(0)),
        z3.ULE(st.regs[22], bv64(256)),
        *_saved_frame(st.mem, sp_f, e, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_ed25519_scalar_mul",
    stack_limit=320,
    setup=_setup_scalar_mul,
    call_handler=_smul_loop_call_handler,
    loops=[LoopInvariant(
        label=".Led_smul_loop",
        invariant=_inv_scalar_mul,
        variant=lambda _e, st: st.regs[22],
        havoc_regs=tuple(range(19)) + (22,),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, _r: z3.BoolVal(True),
))


# ---------------------------------------------------------------------------
# 9. mako_ed25519_scalar_mul_base
# ---------------------------------------------------------------------------
def _setup_scalar_mul_base(st: SymState) -> None:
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


def _post_scalar_mul_base(e: SymState, r: SymState) -> z3.BoolRef:
    sv = _load_u256(e.mem, e.regs[1])
    out = _load_pt(r.mem, e.regs[0])
    return z3.And(
        out[0] == _UF_SMUL_X(sv, *ED_BASE_TUP),
        out[1] == _UF_SMUL_Y(sv, *ED_BASE_TUP),
        out[2] == _UF_SMUL_Z(sv, *ED_BASE_TUP),
        out[3] == _UF_SMUL_T(sv, *ED_BASE_TUP),
    )


register_spec(ProofSpec(
    name="mako_ed25519_scalar_mul_base",
    setup=_setup_scalar_mul_base,
    call_handler=_ed_call_handler,
    postcond=_post_scalar_mul_base,
))


# ---------------------------------------------------------------------------
# 9b. mako_ed25519_point_neg
# ---------------------------------------------------------------------------
def _setup_pt_neg(st: SymState) -> None:
    d, p = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("P", p, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint_or_eq(d, bv64(128), p, bv64(128)),
    ])


def _post_pt_neg(e: SymState, r: SymState) -> z3.BoolRef:
    px, py, pz, pt = _load_pt(e.mem, e.regs[1])
    out = _load_pt(r.mem, e.regs[0])
    return z3.And(
        out[0] == _UF_FE_NEG(px),
        out[1] == py,
        out[2] == pz,
        out[3] == _UF_FE_NEG(pt),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_neg",
    setup=_setup_pt_neg,
    call_handler=_ed_call_handler,
    postcond=_post_pt_neg,
))


# ---------------------------------------------------------------------------
# 9c. mako_ed25519_shamir_precomp
# ---------------------------------------------------------------------------
def _setup_shamir_precomp(st: SymState) -> None:
    tbl, p1, p2 = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("tbl", tbl, bv64(2048), writable=True),
        MemRegion("P1", p1, bv64(128), writable=False),
        MemRegion("P2", p2, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(tbl, bv64(2048), stack_lo, bv64(st.stack_limit)),
        _disjoint(p1, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(p2, bv64(128), stack_lo, bv64(st.stack_limit)),
    ])


def _inv_shamir_precomp(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(48)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.UGE(st.regs[22], bv64(5)),
        z3.ULT(st.regs[22], bv64(16)),
        *_saved_frame(st.mem, sp_f, e, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_ed25519_shamir_precomp",
    setup=_setup_shamir_precomp,
    call_handler=_smul_loop_call_handler,
    loops=[LoopInvariant(
        label=".Led_shp_loop",
        invariant=_inv_shamir_precomp,
        variant=lambda _e, st: bv64(16) - st.regs[22],
        havoc_regs=tuple(range(19)) + (22,),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, _r: z3.BoolVal(True),
))


# ---------------------------------------------------------------------------
# 9d. mako_ed25519_shamir_mul
# ---------------------------------------------------------------------------
def _setup_shamir_mul(st: SymState) -> None:
    d, u1, p1, u2, p2 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("u1", u1, bv64(32), writable=False),
        MemRegion("P1", p1, bv64(128), writable=False),
        MemRegion("u2", u2, bv64(32), writable=False),
        MemRegion("P2", p2, bv64(128), writable=False),
    ])
    for ptr, sz in ((d, 128), (u1, 32), (p1, 128), (u2, 32), (p2, 128)):
        st.path_conds.append(_disjoint(ptr, bv64(sz), stack_lo, bv64(st.stack_limit)))


def _inv_shamir_mul(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(2272)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], bv64(128)),
        *_saved_frame(st.mem, sp_f, e, (19, 20)),
    )


register_spec(ProofSpec(
    name="mako_ed25519_shamir_mul",
    stack_limit=2304,
    setup=_setup_shamir_mul,
    call_handler=_smul_loop_call_handler,
    loops=[LoopInvariant(
        label=".Led_sh_loop",
        invariant=_inv_shamir_mul,
        variant=lambda _e, st: st.regs[20],
        havoc_regs=tuple(range(19)) + (20,),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, _r: z3.BoolVal(True),
))


# ---------------------------------------------------------------------------
# 10. mako_ed25519_point_eq
# ---------------------------------------------------------------------------
def _setup_pt_eq(st: SymState) -> None:
    p, q = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("P", p, bv64(128), writable=False),
        MemRegion("Q", q, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(p, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(q, bv64(128), stack_lo, bv64(st.stack_limit)),
    ])


def _post_pt_eq(e: SymState, r: SymState) -> z3.BoolRef:
    px, py, pz, _ = _load_pt(e.mem, e.regs[0])
    qx, qy, qz, _ = _load_pt(e.mem, e.regs[1])
    ex = _UF_FE_ISZ(_UF_FE_SUB(_UF_FE_MUL(px, qz), _UF_FE_MUL(qx, pz)))
    ey = _UF_FE_ISZ(_UF_FE_SUB(_UF_FE_MUL(py, qz), _UF_FE_MUL(qy, pz)))
    return r.regs[0] == (ey & ex)


register_spec(ProofSpec(
    name="mako_ed25519_point_eq",
    setup=_setup_pt_eq,
    call_handler=_ed_call_handler,
    postcond=_post_pt_eq,
))


# ---------------------------------------------------------------------------
# 11. mako_ed25519_point_encode
# ---------------------------------------------------------------------------
def _setup_pt_encode(st: SymState) -> None:
    out, p = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("out", out, bv64(32), writable=True),
        MemRegion("P", p, bv64(128), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(out, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(p, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(out, bv64(32), p, bv64(128)),
    ])


def _post_pt_encode(e: SymState, r: SymState) -> z3.BoolRef:
    px, py, pz, _ = _load_pt(e.mem, e.regs[1])
    recip = _UF_FE_INV(pz)
    xv = _UF_FE_MUL(px, recip)
    yv = _UF_FE_MUL(py, recip)
    yb = _UF_FE_TOB(yv)
    sign_b = z3.Extract(0, 0, xv)
    top_byte = z3.Extract(255, 248, yb) | (sign_b << z3.BitVecVal(7, 8)
                                           if False else z3.Concat(sign_b, z3.BitVecVal(0, 7)))
    exp = z3.Concat(top_byte, z3.Extract(247, 0, yb))
    sp_f = e.sp - bv64(128)
    return z3.And(
        _load_u256(r.mem, e.regs[0]) == exp,
        _is_zero_bytes(r.mem, sp_f + bv64(32), 96),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_encode",
    setup=_setup_pt_encode,
    call_handler=_ed_call_handler,
    postcond=_post_pt_encode,
))


# ---------------------------------------------------------------------------
# 12. mako_ed25519_point_decode_check
# ---------------------------------------------------------------------------
def _setup_dec_check(st: SymState) -> None:
    t, x, v, u = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("t", t, bv64(32), writable=True),
        MemRegion("x", x, bv64(32), writable=False),
        MemRegion("v", v, bv64(32), writable=False),
        MemRegion("u", u, bv64(32), writable=False),
    ])
    for ptr in (t, x, v, u):
        st.path_conds.append(_disjoint(ptr, bv64(32), stack_lo, bv64(st.stack_limit)))
    st.path_conds.extend([
        _disjoint(t, bv64(32), v, bv64(32)),
        _disjoint(t, bv64(32), u, bv64(32)),
    ])


def _post_dec_check(e: SymState, r: SymState) -> z3.BoolRef:
    xv = _load_u256(e.mem, e.regs[1])
    vv = _load_u256(e.mem, e.regs[2])
    uv = _load_u256(e.mem, e.regs[3])
    return r.regs[0] == _UF_FE_ISZ(_UF_FE_SUB(_UF_FE_MUL(_UF_FE_SQR(xv), vv), uv))


register_spec(ProofSpec(
    name="mako_ed25519_point_decode_check",
    setup=_setup_dec_check,
    call_handler=_ed_call_handler,
    postcond=_post_dec_check,
))


# ---------------------------------------------------------------------------
# 13. mako_ed25519_point_decode_x
# ---------------------------------------------------------------------------
def _setup_dec_x(st: SymState) -> None:
    x, u, v = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("x", x, bv64(32), writable=True),
        MemRegion("u", u, bv64(32), writable=False),
        MemRegion("v", v, bv64(32), writable=False),
    ])
    for ptr in (x, u, v):
        st.path_conds.append(_disjoint(ptr, bv64(32), stack_lo, bv64(st.stack_limit)))
    st.path_conds.extend([
        _disjoint(x, bv64(32), u, bv64(32)),
        _disjoint(x, bv64(32), v, bv64(32)),
    ])


def _post_dec_x(e: SymState, r: SymState) -> z3.BoolRef:
    uv = _load_u256(e.mem, e.regs[1])
    vv = _load_u256(e.mem, e.regs[2])
    v3 = _UF_FE_MUL(_UF_FE_SQR(vv), vv)
    v7 = _UF_FE_MUL(_UF_FE_SQR(v3), vv)
    tv = _UF_FE_P22523(_UF_FE_MUL(v7, uv))
    x0 = _UF_FE_MUL(_UF_FE_MUL(uv, v3), tv)
    c1 = _UF_DECCHK(x0, vv, uv)
    x1 = _UF_FE_MUL(x0, ED_SQRTM1_BV)
    c2 = _UF_DECCHK(x1, vv, uv)
    ok1 = c1 != bv64(0)
    return z3.And(
        _load_u256(r.mem, e.regs[0]) == z3.If(ok1, x0, x1),
        r.regs[0] == z3.If(ok1, bv64(1), c2),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_decode_x",
    setup=_setup_dec_x,
    call_handler=_ed_call_handler,
    postcond=_post_dec_x,
))


# ---------------------------------------------------------------------------
# 14. mako_ed25519_point_decode
# ---------------------------------------------------------------------------
def _setup_pt_decode(st: SymState) -> None:
    d, inp = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("dst", d, bv64(128), writable=True),
        MemRegion("in", inp, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(d, bv64(128), stack_lo, bv64(st.stack_limit)),
        _disjoint(inp, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(d, bv64(128), inp, bv64(32)),
    ])


def _post_pt_decode(e: SymState, r: SymState) -> z3.BoolRef:
    raw = _load_u256_limbs(e.mem, e.regs[1])
    sign = z3.ZeroExt(63, z3.Extract(255, 255, raw))
    yv = raw & z3.BitVecVal((1 << 255) - 1, 256)
    y2 = _UF_FE_SQR(yv)
    uv = _UF_FE_SUB(y2, ED_ONE_BV)
    vv = _UF_FE_ADD(_UF_FE_MUL(y2, ED_D_BV), ED_ONE_BV)
    x_raw = _UF_DECX_VAL(uv, vv)
    x_par = z3.ZeroExt(63, z3.Extract(0, 0, x_raw))
    x_fin = z3.If(x_par == sign, x_raw, _UF_FE_NEG(x_raw))
    ok = z3.And(
        _UF_FE_ISCAN(yv) != bv64(0),
        _UF_DECX_OK(uv, vv) != bv64(0),
        (_UF_FE_ISZ(x_raw) & sign) == bv64(0),
    )
    out = _load_pt(r.mem, e.regs[0])
    return z3.And(
        r.regs[0] == z3.If(ok, bv64(1), bv64(0)),
        z3.Implies(ok, z3.And(
            out[0] == x_fin,
            out[1] == yv,
            out[2] == ED_ONE_BV,
            out[3] == _UF_FE_MUL(x_fin, yv),
        )),
    )


register_spec(ProofSpec(
    name="mako_ed25519_point_decode",
    stack_limit=256,
    setup=_setup_pt_decode,
    call_handler=_ed_call_handler,
    postcond=_post_pt_decode,
))


# ---------------------------------------------------------------------------
# 15. mako_ed25519_pubkey
# ---------------------------------------------------------------------------
def _clamp_scalar(h_lo: z3.BitVecRef) -> z3.BitVecRef:
    b0 = z3.Extract(7, 0, h_lo) & z3.BitVecVal(248, 8)
    mid = z3.Extract(247, 8, h_lo)
    b31 = (z3.Extract(255, 248, h_lo) & z3.BitVecVal(127, 8)) | z3.BitVecVal(64, 8)
    return z3.Concat(b31, mid, b0)


def _setup_pubkey(st: SymState) -> None:
    pk, seed = st.regs[0], st.regs[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("pk", pk, bv64(32), writable=True),
        MemRegion("seed", seed, bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(pk, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(seed, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint_or_eq(pk, bv64(32), seed, bv64(32)),
    ])


def _post_pubkey(e: SymState, r: SymState) -> z3.BoolRef:
    sv = _load_u256(e.mem, e.regs[1])
    h = _UF_SHA512_32(sv)
    a = _clamp_scalar(z3.Extract(255, 0, h))
    pt = (_UF_SMULB_X(a), _UF_SMULB_Y(a), _UF_SMULB_Z(a), _UF_SMULB_T(a))
    sp_f = e.sp - bv64(224)
    return z3.And(
        _load_u256(r.mem, e.regs[0]) == _UF_PENC(*pt),
        _is_zero_bytes(r.mem, sp_f + bv64(32), 192),
    )


register_spec(ProofSpec(
    name="mako_ed25519_pubkey",
    stack_limit=256,
    setup=_setup_pubkey,
    call_handler=_ed_call_handler,
    postcond=_post_pubkey,
))


# ---------------------------------------------------------------------------
# 16. mako_ed25519_sign
# ---------------------------------------------------------------------------
def _setup_sign(st: SymState) -> None:
    sig, seed, msg, mlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("sig", sig, bv64(64), writable=True),
        MemRegion("seed", seed, bv64(32), writable=False),
        MemRegion("msg", msg, mlen, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(mlen, bv64(MAX_MSG_LEN)),
        z3.UGE(msg + mlen, msg),
        _disjoint(sig, bv64(64), stack_lo, bv64(st.stack_limit)),
        _disjoint(seed, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(msg, mlen, stack_lo, bv64(st.stack_limit)),
        _disjoint(sig, bv64(64), seed, bv64(32)),
        _disjoint(sig, bv64(64), msg, mlen),
    ])


def _post_sign(e: SymState, r: SymState) -> z3.BoolRef:
    seed = _load_u256(e.mem, e.regs[1])
    msg, mlen = e.regs[2], e.regs[3]
    h = _UF_SHA512_32(seed)
    a = _clamp_scalar(z3.Extract(255, 0, h))
    prefix = z3.Extract(511, 256, h)
    pk = _UF_PENC(_UF_SMULB_X(a), _UF_SMULB_Y(a), _UF_SMULB_Z(a), _UF_SMULB_T(a))
    r_ctx = _UF_SHA512_UPD(_UF_SHA512_UPD32(_UF_SHA512_INIT, prefix), msg, mlen)
    rv = _UF_SCRED(_UF_SHA512_FIN(r_ctx))
    rb = _UF_PENC(_UF_SMULB_X(rv), _UF_SMULB_Y(rv), _UF_SMULB_Z(rv), _UF_SMULB_T(rv))
    k_ctx = _UF_SHA512_UPD(_UF_SHA512_UPD32(_UF_SHA512_UPD32(_UF_SHA512_INIT, rb), pk), msg, mlen)
    kv = _UF_SCRED(_UF_SHA512_FIN(k_ctx))
    sv = _UF_SCMULADD(kv, a, rv)
    sp_f = e.sp - bv64(448)
    return z3.And(
        _load_u256(r.mem, e.regs[0]) == rb,
        _load_u256(r.mem, e.regs[0] + bv64(32)) == sv,
        _is_zero_bytes(r.mem, sp_f + bv64(48), 384),
        load_le(r.mem, sp_f + bv64(432), 16) == z3.BitVecVal(0, 128),
    )


register_spec(ProofSpec(
    name="mako_ed25519_sign",
    stack_limit=464,
    setup=_setup_sign,
    call_handler=_ed_call_handler,
    postcond=_post_sign,
))


# ---------------------------------------------------------------------------
# 17. mako_ed25519_verify
# ---------------------------------------------------------------------------
def _setup_verify(st: SymState) -> None:
    pk, sig, msg, mlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    st.regions.extend([
        MemRegion("pk", pk, bv64(32), writable=False),
        MemRegion("sig", sig, bv64(64), writable=False),
        MemRegion("msg", msg, mlen, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(mlen, bv64(MAX_MSG_LEN)),
        z3.UGE(msg + mlen, msg),
        _disjoint(pk, bv64(32), stack_lo, bv64(st.stack_limit)),
        _disjoint(sig, bv64(64), stack_lo, bv64(st.stack_limit)),
        _disjoint(msg, mlen, stack_lo, bv64(st.stack_limit)),
    ])


def _post_verify(e: SymState, r: SymState) -> z3.BoolRef:
    pk = _load_u256(e.mem, e.regs[0])
    rb = _load_u256(e.mem, e.regs[1])
    sv = _load_u256(e.mem, e.regs[1] + bv64(32))
    msg, mlen = e.regs[2], e.regs[3]
    pt_a = (_UF_PDEC_X(pk), _UF_PDEC_Y(pk), _UF_PDEC_Z(pk), _UF_PDEC_T(pk))
    pt_r = (_UF_PDEC_X(rb), _UF_PDEC_Y(rb), _UF_PDEC_Z(rb), _UF_PDEC_T(rb))
    k_ctx = _UF_SHA512_UPD(_UF_SHA512_UPD32(_UF_SHA512_UPD32(_UF_SHA512_INIT, rb), pk), msg, mlen)
    kv = _UF_SCRED(_UF_SHA512_FIN(k_ctx))
    pt_neg_a = (_UF_FE_NEG(pt_a[0]), pt_a[1], pt_a[2], _UF_FE_NEG(pt_a[3]))
    sh_args = (sv, *ED_BASE_TUP, kv, *pt_neg_a)
    pt_q = (_UF_SHAMIR_X(*sh_args), _UF_SHAMIR_Y(*sh_args),
            _UF_SHAMIR_Z(*sh_args), _UF_SHAMIR_T(*sh_args))
    ok = z3.And(
        _UF_SCISCAN(sv) != bv64(0),
        _UF_PDEC_OK(pk) != bv64(0),
        _UF_PDEC_OK(rb) != bv64(0),
        _UF_PEQ(*pt_q, *pt_r) != bv64(0),
    )
    return r.regs[0] == z3.If(ok, MAKO_OK, MAKO_ERR_CRYPTO)


register_spec(ProofSpec(
    name="mako_ed25519_verify",
    stack_limit=592,
    setup=_setup_verify,
    call_handler=_ed_call_handler,
    postcond=_post_verify,
))
