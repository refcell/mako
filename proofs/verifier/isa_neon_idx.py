"""ARMv8.2 NEON indexed-element multiply/FMA & rounding/saturating shift-by-immediate plugin.

Auto-discovered by ``isa_ext.py`` on core decoder miss; zero cache impact on
functions that do not execute these opcodes.

Covers 32 opcodes:
  - 4 Vector FP x indexed element (.2S / .4S / .2D):
      VFMLA_E, VFMLS_E, VFMUL_E, VFMULX_E
  - 5 Vector integer x indexed element same-size (.4H / .8H / .2S / .4S):
      VMUL_E, VMLA_E, VMLS_E, VSQDMULH_E, VSQRDMULH_E
  - 9 Vector integer x indexed element widening (* / *2, .4H/.8H/.2S/.4S):
      VSMULL_E, VUMULL_E, VSMLAL_E, VUMLAL_E, VSMLSL_E, VUMLSL_E,
      VSQDMULL_E, VSQDMLAL_E, VSQDMLSL_E
  - 14 Vector rounding & saturating shifts by immediate:
      Same-size: VSRSHR, VURSHR, VSRSRA, VURSRA, VSQSHL_I, VUQSHL_I, VSQSHLU_I
      Narrowing (* / *2): VRSHRN, VSQSHRN, VUQSHRN, VSQSHRUN,
                          VSQRSHRN, VUQRSHRN, VSQRSHRUN
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv64
from isa_fp import _canon_fp_bits, _fp_sort
from isa_vfp_ext import _fp_mulx_bits, _pack_lanes, _split_lanes, _sqdmulh_lane

_FP_IDX_OPS: Dict[Tuple[int, int], str] = {
    (0, 0x1): "VFMLA_E",
    (0, 0x5): "VFMLS_E",
    (0, 0x9): "VFMUL_E",
    (1, 0x9): "VFMULX_E",
}

_INT_SAME_IDX_OPS: Dict[Tuple[int, int], str] = {
    (0, 0x8): "VMUL_E",
    (1, 0x0): "VMLA_E",
    (1, 0x4): "VMLS_E",
    (0, 0xC): "VSQDMULH_E",
    (0, 0xD): "VSQRDMULH_E",
}

_INT_WIDE_IDX_OPS: Dict[Tuple[int, int], str] = {
    (0, 0xA): "VSMULL_E",
    (1, 0xA): "VUMULL_E",
    (0, 0x2): "VSMLAL_E",
    (1, 0x2): "VUMLAL_E",
    (0, 0x6): "VSMLSL_E",
    (1, 0x6): "VUMLSL_E",
    (0, 0xB): "VSQDMULL_E",
    (0, 0x3): "VSQDMLAL_E",
    (0, 0x7): "VSQDMLSL_E",
}

_SH_SAME_OPS: Dict[int, str] = {
    0x0F002400: "VSRSHR",
    0x2F002400: "VURSHR",
    0x0F003400: "VSRSRA",
    0x2F003400: "VURSRA",
    0x0F007400: "VSQSHL_I",
    0x2F007400: "VUQSHL_I",
    0x2F006400: "VSQSHLU_I",
}

_SH_NARROW_OPS: Dict[int, str] = {
    0x0F008C00: "VRSHRN",
    0x0F009400: "VSQSHRN",
    0x2F009400: "VUQSHRN",
    0x2F008400: "VSQSHRUN",
    0x0F009C00: "VSQRSHRN",
    0x2F009C00: "VUQRSHRN",
    0x2F008C00: "VSQRSHRUN",
}

NEON_IDX_OPS = frozenset(
    list(_FP_IDX_OPS.values())
    + list(_INT_SAME_IDX_OPS.values())
    + list(_INT_WIDE_IDX_OPS.values())
    + list(_SH_SAME_OPS.values())
    + list(_SH_NARROW_OPS.values())
)


def _sat_signed(val: z3.BitVecRef, dst_bits: int) -> z3.BitVecRef:
    w = val.size()
    lo = z3.BitVecVal(-(1 << (dst_bits - 1)), w)
    hi = z3.BitVecVal((1 << (dst_bits - 1)) - 1, w)
    min_dst = z3.BitVecVal(1 << (dst_bits - 1), dst_bits)
    max_dst = z3.BitVecVal((1 << (dst_bits - 1)) - 1, dst_bits)
    return z3.If(val > hi, max_dst, z3.If(val < lo, min_dst, z3.Extract(dst_bits - 1, 0, val)))


def _sat_unsigned(val: z3.BitVecRef, dst_bits: int) -> z3.BitVecRef:
    w = val.size()
    hi = z3.BitVecVal((1 << dst_bits) - 1, w)
    max_dst = z3.BitVecVal((1 << dst_bits) - 1, dst_bits)
    return z3.If(z3.UGT(val, hi), max_dst, z3.Extract(dst_bits - 1, 0, val))


def _sat_signed_to_unsigned(val: z3.BitVecRef, dst_bits: int) -> z3.BitVecRef:
    w = val.size()
    zero = z3.BitVecVal(0, w)
    hi = z3.BitVecVal((1 << dst_bits) - 1, w)
    z_dst = z3.BitVecVal(0, dst_bits)
    max_dst = z3.BitVecVal((1 << dst_bits) - 1, dst_bits)
    return z3.If(val < zero, z_dst, z3.If(val > hi, max_dst, z3.Extract(dst_bits - 1, 0, val)))


def decode_ext_insn(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8.2 NEON indexed-element and rounding/saturating shift-by-imm ops."""
    q = (w >> 30) & 1
    u = (w >> 29) & 1
    rd = w & 0x1F
    rn = (w >> 5) & 0x1F

    # 1. Advanced SIMD vector x indexed element: bits [31]=0, [28:24]=01111, [10]=0.
    if (w & 0x9F000400) == 0x0F000000:
        sz = (w >> 22) & 3
        l_bit = (w >> 21) & 1
        m_bit = (w >> 20) & 1
        rm4 = (w >> 16) & 0xF
        op4 = (w >> 12) & 0xF
        h_bit = (w >> 11) & 1
        fop = _FP_IDX_OPS.get((u, op4))
        if fop is not None and sz in (2, 3):
            is_d = sz == 3
            if is_d and (q == 0 or l_bit != 0):
                return None
            rm = (m_bit << 4) | rm4
            idx = h_bit if is_d else ((h_bit << 1) | l_bit)
            return Insn(
                op=fop, rd=rd, rn=rn, rm=rm, sf=q, size=(8 if is_d else 4), extra=idx, raw=w
            )
        iop = _INT_SAME_IDX_OPS.get((u, op4)) or _INT_WIDE_IDX_OPS.get((u, op4))
        if iop is not None and sz in (1, 2):
            if sz == 1:
                rm = rm4
                idx = (h_bit << 2) | (l_bit << 1) | m_bit
                esize = 2
            else:
                rm = (m_bit << 4) | rm4
                idx = (h_bit << 1) | l_bit
                esize = 4
            return Insn(op=iop, rd=rd, rn=rn, rm=rm, sf=q, size=esize, extra=idx, raw=w)

    # 2. Vector rounding / saturating shift by immediate.
    immh = (w >> 19) & 0xF
    if immh != 0:
        sh_mask = w & 0xBF80FC00
        imm7 = (w >> 16) & 0x7F
        sop = _SH_SAME_OPS.get(sh_mask)
        if sop is not None:
            ebits = 8 << (immh.bit_length() - 1)
            if ebits == 64 and q == 0:
                return None
            sh = (imm7 - ebits) if sop in ("VSQSHL_I", "VUQSHL_I", "VSQSHLU_I") else (
                2 * ebits - imm7
            )
            return Insn(op=sop, rd=rd, rn=rn, sf=q, size=(ebits // 8), imm=sh, raw=w)
        nop = _SH_NARROW_OPS.get(sh_mask)
        if nop is not None and immh <= 7:
            ebits = 8 << (immh.bit_length() - 1)
            sh = 2 * ebits - imm7
            return Insn(op=nop, rd=rd, rn=rn, sf=q, size=(ebits // 8), imm=sh, raw=w)

    return None


def _step_fp_idx(st: SymState, insn: Insn) -> z3.BitVecRef:
    op = insn.op
    nb = insn.size
    ebits = nb * 8
    nlanes = (128 if insn.sf else 64) // ebits
    vn = st.vregs[insn.rn]
    vm = st.vregs[insn.rm]
    vd = st.vregs[insn.rd]
    idx = insn.extra
    b_b = z3.Extract((idx + 1) * ebits - 1, idx * ebits, vm)
    a_lanes = _split_lanes(vn, ebits, nlanes)
    d_lanes = _split_lanes(vd, ebits, nlanes)
    sort = _fp_sort(nb)
    rne = z3.RNE()
    b_fp = z3.fpBVToFP(b_b, sort)
    out: List[z3.BitVecRef] = []
    for a_b, c_b in zip(a_lanes, d_lanes):
        if op == "VFMULX_E":
            out.append(_fp_mulx_bits(a_b, b_b, nb))
        elif op == "VFMUL_E":
            out.append(_canon_fp_bits(z3.fpMul(rne, z3.fpBVToFP(a_b, sort), b_fp), nb))
        else:
            a_fp = z3.fpBVToFP(a_b, sort)
            c_fp = z3.fpBVToFP(c_b, sort)
            a_eff = a_fp if op == "VFMLA_E" else z3.fpNeg(a_fp)
            out.append(_canon_fp_bits(z3.fpFMA(rne, a_eff, b_fp, c_fp), nb))
    res = _pack_lanes(out)
    return res if insn.sf else z3.Concat(bv64(0), res)


def _step_int_same_idx(st: SymState, insn: Insn) -> z3.BitVecRef:
    op = insn.op
    ebits = insn.size * 8
    nlanes = (128 if insn.sf else 64) // ebits
    vn = st.vregs[insn.rn]
    vm = st.vregs[insn.rm]
    vd = st.vregs[insn.rd]
    idx = insn.extra
    b = z3.Extract((idx + 1) * ebits - 1, idx * ebits, vm)
    a_lanes = _split_lanes(vn, ebits, nlanes)
    d_lanes = _split_lanes(vd, ebits, nlanes)
    out: List[z3.BitVecRef] = []
    for a, d in zip(a_lanes, d_lanes):
        if op == "VMUL_E":
            out.append(a * b)
        elif op == "VMLA_E":
            out.append(d + (a * b))
        elif op == "VMLS_E":
            out.append(d - (a * b))
        else:
            out.append(_sqdmulh_lane(a, b, ebits, rounding=(op == "VSQRDMULH_E")))
    res = _pack_lanes(out)
    return res if insn.sf else z3.Concat(bv64(0), res)


def _step_int_wide_idx(st: SymState, insn: Insn) -> z3.BitVecRef:
    op = insn.op
    ebits = insn.size * 8
    w2 = 2 * ebits
    nlanes = 64 // ebits
    base_bit = 64 if insn.sf else 0
    vn = st.vregs[insn.rn]
    vm = st.vregs[insn.rm]
    vd = st.vregs[insn.rd]
    idx = insn.extra
    b = z3.Extract((idx + 1) * ebits - 1, idx * ebits, vm)
    a_lanes = _split_lanes(vn, ebits, nlanes, base_bit=base_bit)
    d_lanes = _split_lanes(vd, w2, nlanes)
    out: List[z3.BitVecRef] = []
    if op in ("VSQDMULL_E", "VSQDMLAL_E", "VSQDMLSL_E"):
        # ARMv8 SQDMULL/SQDMLAL/SQDMLSL saturate 2*SInt(a)*SInt(b) first, then acc +/- prod.
        ext = ebits + 1
        b_w = z3.SignExt(ext, b)
        for a, d in zip(a_lanes, d_lanes):
            prod = _sat_signed((z3.SignExt(ext, a) * b_w) << 1, w2)
            if op == "VSQDMULL_E":
                out.append(prod)
            elif op == "VSQDMLAL_E":
                out.append(_sat_signed(z3.SignExt(1, d) + z3.SignExt(1, prod), w2))
            else:
                out.append(_sat_signed(z3.SignExt(1, d) - z3.SignExt(1, prod), w2))
    else:
        signed = op in ("VSMULL_E", "VSMLAL_E", "VSMLSL_E")
        ext_fn = z3.SignExt if signed else z3.ZeroExt
        b_w = ext_fn(ebits, b)
        for a, d in zip(a_lanes, d_lanes):
            prod = ext_fn(ebits, a) * b_w
            if op in ("VSMULL_E", "VUMULL_E"):
                out.append(prod)
            elif op in ("VSMLAL_E", "VUMLAL_E"):
                out.append(d + prod)
            else:
                out.append(d - prod)
    return _pack_lanes(out)


def _step_shift_same(st: SymState, insn: Insn) -> z3.BitVecRef:
    op = insn.op
    ebits = insn.size * 8
    nlanes = (128 if insn.sf else 64) // ebits
    sh = insn.imm
    a_lanes = _split_lanes(st.vregs[insn.rn], ebits, nlanes)
    d_lanes = _split_lanes(st.vregs[insn.rd], ebits, nlanes)
    out: List[z3.BitVecRef] = []
    if op in ("VSRSHR", "VURSHR", "VSRSRA", "VURSRA"):
        signed = op in ("VSRSHR", "VSRSRA")
        acc = op in ("VSRSRA", "VURSRA")
        rnd = z3.BitVecVal(1 << (sh - 1), ebits + 2)
        for a, d in zip(a_lanes, d_lanes):
            if signed:
                shifted = z3.Extract(ebits - 1, 0, (z3.SignExt(2, a) + rnd) >> sh)
            else:
                shifted = z3.Extract(ebits - 1, 0, z3.LShR(z3.ZeroExt(2, a) + rnd, sh))
            out.append((d + shifted) if acc else shifted)
    else:
        for a in a_lanes:
            if op == "VSQSHL_I":
                out.append(_sat_signed(z3.SignExt(ebits, a) << sh, ebits))
            elif op == "VUQSHL_I":
                out.append(_sat_unsigned(z3.ZeroExt(ebits, a) << sh, ebits))
            else:
                out.append(_sat_signed_to_unsigned(z3.SignExt(ebits, a) << sh, ebits))
    res = _pack_lanes(out)
    return res if insn.sf else z3.Concat(bv64(0), res)


def _step_shift_narrow(st: SymState, insn: Insn) -> z3.BitVecRef:
    op = insn.op
    dst_bits = insn.size * 8
    src_bits = 2 * dst_bits
    nlanes = 64 // dst_bits
    sh = insn.imm
    rounding = op in ("VRSHRN", "VSQRSHRN", "VUQRSHRN", "VSQRSHRUN")
    unsigned_src = op in ("VUQSHRN", "VUQRSHRN")
    rnd = z3.BitVecVal((1 << (sh - 1)) if rounding else 0, src_bits + 2)
    a_lanes = _split_lanes(st.vregs[insn.rn], src_bits, nlanes)
    out: List[z3.BitVecRef] = []
    for a in a_lanes:
        if unsigned_src:
            shifted = z3.LShR(z3.ZeroExt(2, a) + rnd, sh)
        else:
            shifted = (z3.SignExt(2, a) + rnd) >> sh
        if op == "VRSHRN":
            out.append(z3.Extract(dst_bits - 1, 0, shifted))
        elif op in ("VSQSHRN", "VSQRSHRN"):
            out.append(_sat_signed(shifted, dst_bits))
        elif op in ("VUQSHRN", "VUQRSHRN"):
            out.append(_sat_unsigned(shifted, dst_bits))
        else:
            out.append(_sat_signed_to_unsigned(shifted, dst_bits))
    half = _pack_lanes(out)
    if insn.sf:
        return z3.Concat(half, z3.Extract(63, 0, st.vregs[insn.rd]))
    return z3.Concat(bv64(0), half)


def step_ext_insn(
    st: SymState, insn: Insn, reloc, func, obligations
) -> Optional[List[Tuple[str, SymState]]]:
    """Symbolically execute ARMv8.2 NEON indexed-element and rounding/saturating shift ops."""
    op = insn.op
    if op not in NEON_IDX_OPS:
        return None
    if op in _FP_IDX_OPS.values():
        res = _step_fp_idx(st, insn)
    elif op in _INT_SAME_IDX_OPS.values():
        res = _step_int_same_idx(st, insn)
    elif op in _INT_WIDE_IDX_OPS.values():
        res = _step_int_wide_idx(st, insn)
    elif op in _SH_SAME_OPS.values():
        res = _step_shift_same(st, insn)
    else:
        res = _step_shift_narrow(st, insn)
    st.vregs[insn.rd] = z3.simplify(res)
    st.pc += 4
    return [("ok", st)]
