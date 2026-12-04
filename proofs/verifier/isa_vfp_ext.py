"""ARMv8.2 NEON vector FP rounding/minmax/pairwise/convert & integer MLA/PMUL/SQDMULH plugin.

Auto-discovered by ``isa_ext.py`` on core decoder miss; zero cache impact on
functions that do not execute these opcodes.

Covers 31 opcodes:
  - 10 Vector FP 3-same (.2S / .4S / .2D):
      VFMAXNM, VFMINNM, VFADDP, VFMAXP, VFMINP, VFMAXNMP, VFMINNMP,
      VFACGT, VFACGE, VFMULX
  - 12 Vector FP 2-reg misc (.2S / .4S / .2D + narrowing/widening):
      VFRINTN, VFRINTP, VFRINTM, VFRINTZ, VFRINTA,
      VFCMEQ_Z, VFCMGT_Z, VFCMGE_Z, VFCMLT_Z, VFCMLE_Z,
      VFCVTN (FCVTN/FCVTN2), VFCVTL (FCVTL/FCVTL2)
  - 4 Vector FP across-lanes (.4S -> Sd):
      VFMAXV, VFMINV, VFMAXNMV, VFMINNMV
  - 5 Integer vector 3-same (.8B/.16B/.4H/.8H/.2S/.4S):
      VMLA, VMLS, VPMUL, VSQDMULH, VSQRDMULH
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64
from isa_fp import _canon_fp_bits, _fp_sort

_VFP_3SAME: Dict[Tuple[int, int, int], str] = {
    (0, 0, 0x18): "VFMAXNM",
    (0, 1, 0x18): "VFMINNM",
    (1, 0, 0x1A): "VFADDP",
    (1, 0, 0x1E): "VFMAXP",
    (1, 1, 0x1E): "VFMINP",
    (1, 0, 0x18): "VFMAXNMP",
    (1, 1, 0x18): "VFMINNMP",
    (1, 1, 0x1D): "VFACGT",
    (1, 0, 0x1D): "VFACGE",
    (0, 0, 0x1B): "VFMULX",
}

_VFP_2REG: Dict[Tuple[int, int, int, int], str] = {
    (0, 0, 1, 0x11): "VFRINTN",
    (0, 1, 1, 0x11): "VFRINTP",
    (0, 0, 1, 0x13): "VFRINTM",
    (0, 1, 1, 0x13): "VFRINTZ",
    (1, 0, 1, 0x11): "VFRINTA",
    (0, 1, 0, 0x1B): "VFCMEQ_Z",
    (0, 1, 0, 0x19): "VFCMGT_Z",
    (1, 1, 0, 0x19): "VFCMGE_Z",
    (0, 1, 0, 0x1D): "VFCMLT_Z",
    (1, 1, 0, 0x1B): "VFCMLE_Z",
}

_VFP_ACROSS: Dict[Tuple[int, int], str] = {
    (0, 0x1F): "VFMAXV",
    (1, 0x1F): "VFMINV",
    (0, 0x19): "VFMAXNMV",
    (1, 0x19): "VFMINNMV",
}

_INT_3SAME: Dict[Tuple[int, int], str] = {
    (0, 0x12): "VMLA",
    (1, 0x12): "VMLS",
    (1, 0x13): "VPMUL",
    (0, 0x16): "VSQDMULH",
    (1, 0x16): "VSQRDMULH",
}

VFP_EXT_OPS = frozenset(
    list(_VFP_3SAME.values())
    + list(_VFP_2REG.values())
    + list(_VFP_ACROSS.values())
    + list(_INT_3SAME.values())
    + ["VFCVTN", "VFCVTL"]
)


def _split_lanes(
    vec: z3.BitVecRef, ebits: int, nlanes: int, base_bit: int = 0
) -> List[z3.BitVecRef]:
    return [
        z3.Extract(base_bit + (i + 1) * ebits - 1, base_bit + i * ebits, vec)
        for i in range(nlanes)
    ]


def _pack_lanes(lanes: List[z3.BitVecRef]) -> z3.BitVecRef:
    return lanes[0] if len(lanes) == 1 else z3.Concat(*reversed(lanes))


def _fp_any_sort(nb: int) -> z3.FPSortRef:
    return z3.Float16() if nb == 2 else _fp_sort(nb)


def _canon_any_fp(fp_val: z3.FPRef, nb: int) -> z3.BitVecRef:
    if nb == 2:
        qnan = z3.BitVecVal(0x7E00, 16)
        return z3.simplify(z3.If(z3.fpIsNaN(fp_val), qnan, z3.fpToIEEEBV(fp_val)))
    return _canon_fp_bits(fp_val, nb)


def _fp_minmax_bits(
    a_b: z3.BitVecRef, b_b: z3.BitVecRef, nb: int, is_max: bool, is_num: bool
) -> z3.BitVecRef:
    sort = _fp_sort(nb)
    a, b = z3.fpBVToFP(a_b, sort), z3.fpBVToFP(b_b, sort)
    qnan = bv64(0x7FF8000000000000) if nb == 8 else bv32(0x7FC00000)
    pos0 = z3.fpToIEEEBV(z3.fpZero(sort, False))
    neg0 = z3.fpToIEEEBV(z3.fpZero(sort, True))
    both_zero = z3.And(z3.fpIsZero(a), z3.fpIsZero(b))
    z_res = (
        z3.If(z3.Or(z3.Not(z3.fpIsNegative(a)), z3.Not(z3.fpIsNegative(b))), pos0, neg0)
        if is_max
        else z3.If(z3.Or(z3.fpIsNegative(a), z3.fpIsNegative(b)), neg0, pos0)
    )
    cmp_sel = z3.If(z3.fpGT(a, b) if is_max else z3.fpLT(a, b), a_b, b_b)
    core = z3.If(both_zero, z_res, cmp_sel)
    if is_num:
        qbit = 51 if nb == 8 else 22
        qmask = bv64(1 << 51) if nb == 8 else bv32(1 << 22)
        a_nan, b_nan = z3.fpIsNaN(a), z3.fpIsNaN(b)
        a_snan = z3.And(a_nan, z3.Extract(qbit, qbit, a_b) == z3.BitVecVal(0, 1))
        b_snan = z3.And(b_nan, z3.Extract(qbit, qbit, b_b) == z3.BitVecVal(0, 1))
        res = z3.If(
            a_snan,
            a_b | qmask,
            z3.If(
                b_snan,
                b_b | qmask,
                z3.If(
                    z3.And(a_nan, b_nan),
                    a_b,
                    z3.If(a_nan, b_b, z3.If(b_nan, a_b, core)),
                ),
            ),
        )
    else:
        res = z3.If(z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b)), qnan, core)
    return z3.simplify(res)


def _fp_mulx_bits(a_b: z3.BitVecRef, b_b: z3.BitVecRef, nb: int) -> z3.BitVecRef:
    sort = _fp_sort(nb)
    a, b = z3.fpBVToFP(a_b, sort), z3.fpBVToFP(b_b, sort)
    zero_inf = z3.Or(
        z3.And(z3.fpIsZero(a), z3.fpIsInf(b)),
        z3.And(z3.fpIsInf(a), z3.fpIsZero(b)),
    )
    sign_neg = z3.Xor(z3.fpIsNegative(a), z3.fpIsNegative(b))
    two_pos = bv64(0x4000000000000000) if nb == 8 else bv32(0x40000000)
    two_neg = bv64(0xC000000000000000) if nb == 8 else bv32(0xC0000000)
    normal = _canon_fp_bits(z3.fpMul(z3.RNE(), a, b), nb)
    return z3.simplify(z3.If(zero_inf, z3.If(sign_neg, two_neg, two_pos), normal))


def _fp_pair_op(op: str, a_b: z3.BitVecRef, b_b: z3.BitVecRef, nb: int) -> z3.BitVecRef:
    if op == "VFADDP":
        sort = _fp_sort(nb)
        return _canon_fp_bits(
            z3.fpAdd(z3.RNE(), z3.fpBVToFP(a_b, sort), z3.fpBVToFP(b_b, sort)), nb
        )
    return _fp_minmax_bits(
        a_b, b_b, nb, is_max=op in ("VFMAXP", "VFMAXNMP"), is_num=op in ("VFMAXNMP", "VFMINNMP")
    )


def _pmul_byte(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    acc = z3.BitVecVal(0, 8)
    for k in range(8):
        bit = z3.Extract(k, k, b)
        term = a if k == 0 else (a << k)
        acc = acc ^ z3.If(bit == z3.BitVecVal(1, 1), term, z3.BitVecVal(0, 8))
    return acc


def _sqdmulh_lane(a: z3.BitVecRef, b: z3.BitVecRef, ebits: int, rounding: bool) -> z3.BitVecRef:
    w2 = 2 * ebits
    min_i = z3.BitVecVal(1 << (ebits - 1), ebits)
    max_i = z3.BitVecVal((1 << (ebits - 1)) - 1, ebits)
    prod = (z3.SignExt(ebits, a) * z3.SignExt(ebits, b)) << 1
    if rounding:
        prod = prod + z3.BitVecVal(1 << (ebits - 1), w2)
    hi = z3.Extract(w2 - 1, ebits, prod)
    return z3.If(z3.And(a == min_i, b == min_i), max_i, hi)


def decode_ext_insn(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8.2 NEON vector FP extended & integer MLA/PMUL/SQDMULH instructions."""
    q = (w >> 30) & 1
    u = (w >> 29) & 1
    rd = w & 0x1F
    rn = (w >> 5) & 0x1F

    # 1. Vector FP across-lanes (.4S -> Sd): FMAXV, FMINV, FMAXNMV, FMINNMV.
    if (w & 0xFF7F0C00) == 0x6E300800:
        o2 = (w >> 23) & 1
        op5 = (w >> 11) & 0x1F
        op = _VFP_ACROSS.get((o2, op5))
        if op is not None:
            return Insn(op=op, rd=rd, rn=rn, size=4, extra=16, raw=w)

    # 2. Vector FP 3-same (.2S / .4S / .2D).
    if (w & 0x9F200400) == 0x0E200400:
        o2 = (w >> 23) & 1
        sz1 = (w >> 22) & 1
        op5 = (w >> 11) & 0x1F
        rm = (w >> 16) & 0x1F
        vop = _VFP_3SAME.get((u, o2, op5))
        if vop is not None and not (q == 0 and sz1 == 1):
            return Insn(
                op=vop, rd=rd, rn=rn, rm=rm, size=(8 if sz1 else 4), extra=(16 if q else 8), raw=w
            )
        # Integer vector 3-same (VMLA, VMLS, VPMUL, VSQDMULH, VSQRDMULH).
        sz2 = (w >> 22) & 3
        iop = _INT_3SAME.get((u, op5))
        if iop is not None:
            if iop in ("VMLA", "VMLS") and sz2 <= 2:
                return Insn(op=iop, rd=rd, rn=rn, rm=rm, sf=q, size=(1 << sz2), raw=w)
            if iop == "VPMUL" and sz2 == 0:
                return Insn(op=iop, rd=rd, rn=rn, rm=rm, sf=q, size=1, raw=w)
            if iop in ("VSQDMULH", "VSQRDMULH") and sz2 in (1, 2):
                return Insn(op=iop, rd=rd, rn=rn, rm=rm, sf=q, size=(1 << sz2), raw=w)

    # 3. Vector FP 2-reg misc (VFRINT*, VFCM*_Z, VFCVTN/2, VFCVTL/2).
    if (w & 0x9F3E0C00) == 0x0E200800:
        o2 = (w >> 23) & 1
        sz1 = (w >> 22) & 1
        b16 = (w >> 16) & 1
        op5 = (w >> 11) & 0x1F
        vop = _VFP_2REG.get((u, o2, b16, op5))
        if vop is not None and not (q == 0 and sz1 == 1):
            return Insn(
                op=vop, rd=rd, rn=rn, size=(8 if sz1 else 4), extra=(16 if q else 8), raw=w
            )
        if u == 0 and o2 == 0 and b16 == 1 and op5 in (0x0D, 0x0F):
            cvop = "VFCVTN" if op5 == 0x0D else "VFCVTL"
            return Insn(op=cvop, rd=rd, rn=rn, sf=q, size=(4 if sz1 else 2), raw=w)

    return None


def step_ext_insn(
    st: SymState, insn: Insn, reloc, func, obligations
) -> Optional[List[Tuple[str, SymState]]]:
    """Symbolically execute ARMv8.2 NEON vector FP extended & integer MLA/PMUL/SQDMULH ops."""
    op = insn.op
    if op not in VFP_EXT_OPS:
        return None
    next_pc = st.pc + 4

    # 1. Vector FP across-lanes (.4S -> scalar S).
    if op in ("VFMAXV", "VFMINV", "VFMAXNMV", "VFMINNMV"):
        lanes = _split_lanes(st.read_vreg(insn.rn, 128), 32, 4)
        is_max = op in ("VFMAXV", "VFMAXNMV")
        is_num = op in ("VFMAXNMV", "VFMINNMV")
        p0 = _fp_minmax_bits(lanes[0], lanes[1], 4, is_max=is_max, is_num=is_num)
        p1 = _fp_minmax_bits(lanes[2], lanes[3], 4, is_max=is_max, is_num=is_num)
        res = _fp_minmax_bits(p0, p1, 4, is_max=is_max, is_num=is_num)
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    # 2. Vector FP narrowing/widening conversions (FCVTN/FCVTN2, FCVTL/FCVTL2).
    if op == "VFCVTN":
        dst_nb = insn.size
        src_nb = dst_nb * 2
        nlanes = 8 // dst_nb
        src_lanes = _split_lanes(st.read_vreg(insn.rn, 128), src_nb * 8, nlanes)
        s_src, s_dst = _fp_any_sort(src_nb), _fp_any_sort(dst_nb)
        out = [
            _canon_any_fp(z3.fpToFP(z3.RNE(), z3.fpBVToFP(x, s_src), s_dst), dst_nb)
            for x in src_lanes
        ]
        lo64 = _pack_lanes(out)
        if insn.sf:
            prev_lo = st.read_vreg(insn.rd, 64)
            st.write_vreg(insn.rd, z3.Concat(lo64, prev_lo))
        else:
            st.write_vreg(insn.rd, lo64)
        st.pc = next_pc
        return [("next", st)]

    if op == "VFCVTL":
        src_nb = insn.size
        dst_nb = src_nb * 2
        nlanes = 8 // src_nb
        base = 64 if insn.sf else 0
        src_lanes = _split_lanes(st.read_vreg(insn.rn, 128), src_nb * 8, nlanes, base)
        s_src, s_dst = _fp_any_sort(src_nb), _fp_any_sort(dst_nb)
        out = [
            _canon_any_fp(z3.fpToFP(z3.RNE(), z3.fpBVToFP(x, s_src), s_dst), dst_nb)
            for x in src_lanes
        ]
        st.write_vreg(insn.rd, _pack_lanes(out))
        st.pc = next_pc
        return [("next", st)]

    # 3. Integer vector 3-same (VMLA, VMLS, VPMUL, VSQDMULH, VSQRDMULH).
    if op in ("VMLA", "VMLS", "VPMUL", "VSQDMULH", "VSQRDMULH"):
        vbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = vbits // ebits
        al = _split_lanes(st.read_vreg(insn.rn, vbits), ebits, nlanes)
        bl = _split_lanes(st.read_vreg(insn.rm, vbits), ebits, nlanes)
        if op in ("VMLA", "VMLS"):
            dl = _split_lanes(st.read_vreg(insn.rd, vbits), ebits, nlanes)
            out = [
                (d + a * b) if op == "VMLA" else (d - a * b) for d, a, b in zip(dl, al, bl)
            ]
        elif op == "VPMUL":
            out = [_pmul_byte(a, b) for a, b in zip(al, bl)]
        else:
            out = [_sqdmulh_lane(a, b, ebits, op == "VSQRDMULH") for a, b in zip(al, bl)]
        st.write_vreg(insn.rd, _pack_lanes(out))
        st.pc = next_pc
        return [("next", st)]

    # 4. Vector FP 3-same & 2-reg misc (.2S / .4S / .2D).
    nb = insn.size
    nbits = nb * 8
    vbytes = int(insn.extra)
    vbits = vbytes * 8
    nlanes = vbytes // nb
    sort = _fp_sort(nb)
    al = _split_lanes(st.read_vreg(insn.rn, vbits), nbits, nlanes)

    if op in ("VFADDP", "VFMAXP", "VFMINP", "VFMAXNMP", "VFMINNMP"):
        bl = _split_lanes(st.read_vreg(insn.rm, vbits), nbits, nlanes)
        cat = al + bl
        out = [_fp_pair_op(op, cat[2 * i], cat[2 * i + 1], nb) for i in range(nlanes)]
    elif op in ("VFMAXNM", "VFMINNM"):
        bl = _split_lanes(st.read_vreg(insn.rm, vbits), nbits, nlanes)
        out = [
            _fp_minmax_bits(a, b, nb, is_max=(op == "VFMAXNM"), is_num=True)
            for a, b in zip(al, bl)
        ]
    elif op == "VFMULX":
        bl = _split_lanes(st.read_vreg(insn.rm, vbits), nbits, nlanes)
        out = [_fp_mulx_bits(a, b, nb) for a, b in zip(al, bl)]
    elif op in ("VFACGT", "VFACGE"):
        bl = _split_lanes(st.read_vreg(insn.rm, vbits), nbits, nlanes)
        ones = z3.BitVecVal((1 << nbits) - 1, nbits)
        zeros = z3.BitVecVal(0, nbits)
        out = []
        for a_b, b_b in zip(al, bl):
            aa = z3.fpAbs(z3.fpBVToFP(a_b, sort))
            bb = z3.fpAbs(z3.fpBVToFP(b_b, sort))
            cond = z3.fpGT(aa, bb) if op == "VFACGT" else z3.fpGEQ(aa, bb)
            out.append(z3.simplify(z3.If(cond, ones, zeros)))
    elif op in ("VFRINTN", "VFRINTP", "VFRINTM", "VFRINTZ", "VFRINTA"):
        rm_map = {
            "VFRINTN": z3.RNE(),
            "VFRINTP": z3.RTP(),
            "VFRINTM": z3.RTN(),
            "VFRINTZ": z3.RTZ(),
            "VFRINTA": z3.RNA(),
        }
        rm_z3 = rm_map[op]
        out = [
            _canon_fp_bits(z3.fpRoundToIntegral(rm_z3, z3.fpBVToFP(a_b, sort)), nb) for a_b in al
        ]
    else:
        # VFCMEQ_Z, VFCMGT_Z, VFCMGE_Z, VFCMLT_Z, VFCMLE_Z
        z0 = z3.fpZero(sort, False)
        ones = z3.BitVecVal((1 << nbits) - 1, nbits)
        zeros = z3.BitVecVal(0, nbits)
        out = []
        for a_b in al:
            a = z3.fpBVToFP(a_b, sort)
            if op == "VFCMEQ_Z":
                cond = z3.fpEQ(a, z0)
            elif op == "VFCMGT_Z":
                cond = z3.fpGT(a, z0)
            elif op == "VFCMGE_Z":
                cond = z3.fpGEQ(a, z0)
            elif op == "VFCMLT_Z":
                cond = z3.fpLT(a, z0)
            else:
                cond = z3.fpLEQ(a, z0)
            out.append(z3.simplify(z3.If(cond, ones, zeros)))

    st.write_vreg(insn.rd, _pack_lanes(out))
    st.pc = next_pc
    return [("next", st)]
