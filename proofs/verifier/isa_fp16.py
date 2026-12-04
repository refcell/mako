"""ARMv8.2 IEEE-754 FP16 (scalar & .4H/.8H SIMD) + NEON shift-insert/narrow/long ISA plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64, eval_cond
from obj_loader import FuncImage, Reloc

FP16_EXT_OPS = frozenset({
    # Scalar IEEE-754 Half-Precision FP16 (ftype = 0b11)
    "FADD_H", "FSUB_H", "FMUL_H", "FDIV_H", "FMAX_H", "FMIN_H", "FMAXNM_H", "FMINNM_H",
    "FMADD_H", "FMSUB_H", "FNMADD_H", "FNMSUB_H",
    "FMOV_H", "FABS_H", "FNEG_H", "FSQRT_H", "FCVT_H",
    "FRINTN_H", "FRINTP_H", "FRINTM_H", "FRINTZ_H", "FRINTA_H",
    "FCMP_H", "FCMP_HZ", "FCSEL_H",
    "SCVTF_H", "UCVTF_H", "FCVTZS_H", "FCVTZU_H",
    # Vector IEEE-754 FP16 SIMD (.4H / .8H)
    "VFADD_H", "VFSUB_H", "VFMUL_H", "VFDIV_H", "VFMLA_H", "VFMLS_H",
    "VFMAX_H", "VFMIN_H", "VFABS_H", "VFNEG_H", "VFSQRT_H",
    "VFCMEQ_H", "VFCMGT_H", "VFCMGE_H",
    "VSCVTF_H", "VUCVTF_H", "VFCVTZS_H", "VFCVTZU_H",
    # Vector Shift-Insert / Shift-Accumulate / Narrow / Long
    "VSLI", "VSRI", "VSSRA", "VUSRA", "VSHRN", "VSSHLL", "VUSHLL",
})

_FP16_2_OPS = {
    0: "FMUL_H", 1: "FDIV_H", 2: "FADD_H", 3: "FSUB_H",
    4: "FMAX_H", 5: "FMIN_H", 6: "FMAXNM_H", 7: "FMINNM_H",
}
_FP16_3_OPS = {(0, 0): "FMADD_H", (0, 1): "FMSUB_H", (1, 0): "FNMADD_H", (1, 1): "FNMSUB_H"}
_FP16_1_OPS = {
    0: "FMOV_H", 1: "FABS_H", 2: "FNEG_H", 3: "FSQRT_H",
    8: "FRINTN_H", 9: "FRINTP_H", 10: "FRINTM_H", 11: "FRINTZ_H", 12: "FRINTA_H",
}
_VFP16_3_OPS = {
    (0, 0, 0x02): "VFADD_H", (0, 1, 0x02): "VFSUB_H",
    (1, 0, 0x03): "VFMUL_H", (1, 0, 0x07): "VFDIV_H",
    (0, 0, 0x01): "VFMLA_H", (0, 1, 0x01): "VFMLS_H",
    (0, 0, 0x06): "VFMAX_H", (0, 1, 0x06): "VFMIN_H",
    (0, 0, 0x04): "VFCMEQ_H", (1, 1, 0x04): "VFCMGT_H", (1, 0, 0x04): "VFCMGE_H",
}
_VFP16_2_OPS = {
    (0, 1, 0, 0x1F): "VFABS_H", (1, 1, 0, 0x1F): "VFNEG_H", (1, 1, 1, 0x1F): "VFSQRT_H",
    (0, 0, 1, 0x1B): "VSCVTF_H", (1, 0, 1, 0x1B): "VUCVTF_H",
    (0, 1, 1, 0x17): "VFCVTZS_H", (1, 1, 1, 0x17): "VFCVTZU_H",
}


def _bv16(v: int) -> z3.BitVecRef:
    return z3.BitVecVal(v & 0xFFFF, 16)


def _fp_sort(nbytes: int) -> z3.FPSortRef:
    if nbytes == 2:
        return z3.Float16()
    return z3.Float64() if nbytes == 8 else z3.Float32()


def _qnan(nbytes: int) -> z3.BitVecRef:
    if nbytes == 2:
        return _bv16(0x7E00)
    return bv64(0x7FF8000000000000) if nbytes == 8 else bv32(0x7FC00000)


def _canon_bits(fp_val: z3.FPRef, nbytes: int) -> z3.BitVecRef:
    return z3.simplify(z3.If(z3.fpIsNaN(fp_val), _qnan(nbytes), z3.fpToIEEEBV(fp_val)))


def _fp16_to_int(x: z3.FPRef, w_int: int, signed: bool) -> z3.BitVecRef:
    """Convert Float16 to signed/unsigned int (16/32/64-bit) with ARMv8 RTZ saturation."""
    sort = z3.Float16()
    int_sort = z3.BitVecSort(w_int)
    zero_i = z3.BitVecVal(0, w_int)
    pos_inf = z3.And(z3.fpIsInf(x), z3.Not(z3.fpIsNegative(x)))
    neg_inf = z3.And(z3.fpIsInf(x), z3.fpIsNegative(x))
    if signed:
        max_i = z3.BitVecVal((1 << (w_int - 1)) - 1, w_int)
        min_i = z3.BitVecVal(1 << (w_int - 1), w_int)
        conv = z3.fpToSBV(z3.RTZ(), x, int_sort)
        if w_int == 16:
            hi_fp = z3.FPVal(32768.0, sort)
            lo_fp = z3.FPVal(-32768.0, sort)
            return z3.simplify(z3.If(
                z3.fpIsNaN(x), zero_i,
                z3.If(z3.fpGEQ(x, hi_fp), max_i, z3.If(z3.fpLEQ(x, lo_fp), min_i, conv)),
            ))
        # Every finite Float16 (|x| <= 65504) fits strictly inside int32 / int64.
        return z3.simplify(z3.If(
            z3.fpIsNaN(x), zero_i,
            z3.If(pos_inf, max_i, z3.If(neg_inf, min_i, conv)),
        ))
    max_u = z3.BitVecVal((1 << w_int) - 1, w_int)
    conv = z3.fpToUBV(z3.RTZ(), x, int_sort)
    # Every non-negative finite Float16 (<= 65504) fits strictly inside uint16 / uint32 / uint64.
    return z3.simplify(z3.If(
        z3.Or(z3.fpIsNaN(x), z3.fpLEQ(x, z3.fpZero(sort, False))),
        zero_i,
        z3.If(pos_inf, max_u, conv),
    ))


def _fp16_minmax(op: str, a_b: z3.BitVecRef, b_b: z3.BitVecRef) -> z3.BitVecRef:
    sort = z3.Float16()
    a = z3.fpBVToFP(a_b, sort)
    b = z3.fpBVToFP(b_b, sort)
    qnan = _bv16(0x7E00)
    pos0 = z3.fpToIEEEBV(z3.fpZero(sort, False))
    neg0 = z3.fpToIEEEBV(z3.fpZero(sort, True))
    both_zero = z3.And(z3.fpIsZero(a), z3.fpIsZero(b))
    is_max = op in ("FMAX_H", "FMAXNM_H", "VFMAX_H")
    z_res = (
        z3.If(z3.Or(z3.Not(z3.fpIsNegative(a)), z3.Not(z3.fpIsNegative(b))), pos0, neg0)
        if is_max
        else z3.If(z3.Or(z3.fpIsNegative(a), z3.fpIsNegative(b)), neg0, pos0)
    )
    cmp_sel = z3.If(z3.fpGT(a, b) if is_max else z3.fpLT(a, b), a_b, b_b)
    core = z3.If(both_zero, z_res, cmp_sel)
    if op in ("FMAXNM_H", "FMINNM_H"):
        qmask = _bv16(1 << 9)
        a_nan, b_nan = z3.fpIsNaN(a), z3.fpIsNaN(b)
        a_snan = z3.And(a_nan, z3.Extract(9, 9, a_b) == z3.BitVecVal(0, 1))
        b_snan = z3.And(b_nan, z3.Extract(9, 9, b_b) == z3.BitVecVal(0, 1))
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


def _vfp16_lane(
    op: str, a_b: z3.BitVecRef, b_b: Optional[z3.BitVecRef], d_b: Optional[z3.BitVecRef]
) -> z3.BitVecRef:
    sort = z3.Float16()
    rne = z3.RNE()
    if op == "VFABS_H":
        return a_b & _bv16(0x7FFF)
    if op == "VFNEG_H":
        return a_b ^ _bv16(0x8000)
    if op in ("VSCVTF_H", "VUCVTF_H"):
        fp_v = z3.fpToFP(rne, a_b, sort) if op == "VSCVTF_H" else z3.fpToFPUnsigned(rne, a_b, sort)
        return _canon_bits(fp_v, 2)
    a = z3.fpBVToFP(a_b, sort)
    if op == "VFSQRT_H":
        return _canon_bits(z3.fpSqrt(rne, a), 2)
    if op in ("VFCVTZS_H", "VFCVTZU_H"):
        return _fp16_to_int(a, 16, signed=(op == "VFCVTZS_H"))
    assert b_b is not None
    if op in ("VFMAX_H", "VFMIN_H"):
        return _fp16_minmax(op, a_b, b_b)
    b = z3.fpBVToFP(b_b, sort)
    if op == "VFADD_H":
        return _canon_bits(z3.fpAdd(rne, a, b), 2)
    if op == "VFSUB_H":
        return _canon_bits(z3.fpSub(rne, a, b), 2)
    if op == "VFMUL_H":
        return _canon_bits(z3.fpMul(rne, a, b), 2)
    if op == "VFDIV_H":
        return _canon_bits(z3.fpDiv(rne, a, b), 2)
    if op in ("VFMLA_H", "VFMLS_H"):
        assert d_b is not None
        c = z3.fpBVToFP(d_b, sort)
        r = z3.fpFMA(rne, a if op == "VFMLA_H" else z3.fpNeg(a), b, c)
        return _canon_bits(r, 2)
    ones, zeros = _bv16(0xFFFF), _bv16(0)
    if op == "VFCMEQ_H":
        return z3.simplify(z3.If(z3.fpEQ(a, b), ones, zeros))
    if op == "VFCMGT_H":
        return z3.simplify(z3.If(z3.fpGT(a, b), ones, zeros))
    return z3.simplify(z3.If(z3.fpGEQ(a, b), ones, zeros))


def decode_fp16_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8.2 scalar/vector FP16 and NEON shift-insert/accumulate/narrow/long opcodes."""
    # Scalar FP16 2-source (ftype = 0b11)
    if (w & 0xFFE00C00) == 0x1EE00800:
        op = _FP16_2_OPS.get((w >> 12) & 0xF)
        if op is not None:
            return Insn(
                op=op, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, size=2, raw=w
            )

    # Scalar FP16 3-source (FMADD/FMSUB/FNMADD/FNMSUB, ftype = 0b11)
    if (w & 0xFFC00000) == 0x1FC00000:
        o1, o0 = (w >> 21) & 1, (w >> 15) & 1
        return Insn(
            op=_FP16_3_OPS[(o1, o0)], rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, ra=(w >> 10) & 0x1F, size=2, raw=w,
        )

    # Scalar FP16 1-source (FMOV/FABS/FNEG/FSQRT/FRINT*)
    if (w & 0xFFE07C00) == 0x1EE04000:
        opc = (w >> 15) & 0x3F
        if opc in _FP16_1_OPS:
            return Insn(op=_FP16_1_OPS[opc], rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=2, raw=w)

    # Scalar FCVT involving FP16: H<-S (0,7), H<-D (1,7), S<-H (3,4), D<-H (3,5)
    if (w & 0xFF207C00) == 0x1E204000:
        ftype, opc = (w >> 22) & 3, (w >> 15) & 0x3F
        cvt_map = {(0, 7): (4, 2), (1, 7): (8, 2), (3, 4): (2, 4), (3, 5): (2, 8)}
        pair = cvt_map.get((ftype, opc))
        if pair is not None:
            return Insn(
                op="FCVT_H", rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=pair[0], extra=pair[1], raw=w,
            )

    # Scalar FP16 Compare: FCMP / FCMP #0.0
    if (w & 0xFFE0FC07) == 0x1EE02000 and ((w >> 4) & 1) == 0:
        is_zero = bool((w >> 3) & 1)
        return Insn(
            op="FCMP_HZ" if is_zero else "FCMP_H",
            rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, size=2, raw=w,
        )

    # Scalar FP16 Conditional Select: FCSEL
    if (w & 0xFFE00C00) == 0x1EE00C00:
        return Insn(
            op="FCSEL_H", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            cond=(w >> 12) & 0xF, size=2, raw=w,
        )

    # Scalar FP16 Int <-> FP Conversions
    conv_map = {
        0x1EE20000: "SCVTF_H", 0x1EE30000: "UCVTF_H",
        0x1EF80000: "FCVTZS_H", 0x1EF90000: "FCVTZU_H",
    }
    cop = conv_map.get(w & 0x7FFFFC00)
    if cop is not None:
        return Insn(
            op=cop, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=2, raw=w
        )

    # Vector FP16 3-Same (.4H / .8H)
    if (w & 0x9F600400) == 0x0E400400:
        q, u, o2, op5 = (w >> 30) & 1, (w >> 29) & 1, (w >> 23) & 1, (w >> 11) & 0x1F
        vop = _VFP16_3_OPS.get((u, o2, op5))
        if vop is not None:
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=2, extra=(16 if q else 8), raw=w,
            )

    # Vector FP16 2-Reg Misc (.4H / .8H)
    if (w & 0x9F7E0C00) == 0x0E780800:
        q, u, o2 = (w >> 30) & 1, (w >> 29) & 1, (w >> 23) & 1
        b16, op5 = (w >> 16) & 1, (w >> 11) & 0x1F
        vop = _VFP16_2_OPS.get((u, o2, b16, op5))
        if vop is not None:
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=2, extra=(16 if q else 8), raw=w,
            )

    # Vector Shift-Insert / Accumulate / Narrow / Long (immh != 0)
    immh = (w >> 19) & 0xF
    if immh != 0:
        sh_mask = w & 0xBF80FC00
        q = (w >> 30) & 1
        imm7 = (w >> 16) & 0x7F
        esh = immh.bit_length() - 1
        ebits = 8 << esh
        if sh_mask in (0x2F005400, 0x2F004400, 0x0F001400, 0x2F001400):
            if q == 0 and ebits == 64:
                return None
            if sh_mask == 0x2F005400:
                op, amt = "VSLI", imm7 - ebits
            elif sh_mask == 0x2F004400:
                op, amt = "VSRI", 2 * ebits - imm7
            elif sh_mask == 0x0F001400:
                op, amt = "VSSRA", 2 * ebits - imm7
            else:
                op, amt = "VUSRA", 2 * ebits - imm7
            return Insn(
                op=op, rd=w & 0x1F, rn=(w >> 5) & 0x1F, imm=amt,
                size=ebits // 8, extra=(16 if q else 8), raw=w,
            )
        if immh <= 7 and sh_mask in (0x0F008400, 0x0F00A400, 0x2F00A400):
            if sh_mask == 0x0F008400:
                op, amt = "VSHRN", 2 * ebits - imm7
            elif sh_mask == 0x0F00A400:
                op, amt = "VSSHLL", imm7 - ebits
            else:
                op, amt = "VUSHLL", imm7 - ebits
            return Insn(
                op=op, rd=w & 0x1F, rn=(w >> 5) & 0x1F, imm=amt,
                size=ebits // 8, extra=q, raw=w,
            )

    return None


def _step_vector_shift(st: SymState, insn: Insn, next_pc: int) -> List[Tuple[str, SymState]]:
    op = insn.op
    ebits = insn.size * 8
    sh = insn.imm
    if op in ("VSLI", "VSRI", "VSSRA", "VUSRA"):
        vbits = insn.extra * 8
        nlanes = vbits // ebits
        vn = st.read_vreg(insn.rn, vbits)
        vd = st.read_vreg(insn.rd, vbits)
        lanes: List[z3.BitVecRef] = []
        for i in range(nlanes):
            lo, hi = i * ebits, (i + 1) * ebits - 1
            a = z3.Extract(hi, lo, vn)
            d = z3.Extract(hi, lo, vd)
            if op == "VSLI":
                if sh == 0:
                    res = a
                else:
                    low_mask = z3.BitVecVal((1 << sh) - 1, ebits)
                    res = (a << z3.BitVecVal(sh, ebits)) | (d & low_mask)
            elif op == "VSRI":
                if sh == ebits:
                    res = d
                else:
                    low_bits = ebits - sh
                    hi_mask = z3.BitVecVal(((1 << ebits) - 1) ^ ((1 << low_bits) - 1), ebits)
                    res = (d & hi_mask) | z3.LShR(a, z3.BitVecVal(sh, ebits))
            elif op == "VUSRA":
                shifted = (
                    z3.BitVecVal(0, ebits) if sh == ebits
                    else z3.LShR(a, z3.BitVecVal(sh, ebits))
                )
                res = d + shifted
            else:
                if sh == ebits:
                    sign = z3.Extract(ebits - 1, ebits - 1, a)
                    shifted = z3.SignExt(ebits - 1, sign)
                else:
                    shifted = a >> z3.BitVecVal(sh, ebits)
                res = d + shifted
            lanes.append(res)
        packed = z3.Concat(*reversed(lanes)) if len(lanes) > 1 else lanes[0]
        st.write_vreg(insn.rd, packed)
        st.pc = next_pc
        return [("next", st)]

    if op == "VSHRN":
        src_bits = ebits * 2
        nlanes = 64 // ebits
        vn = st.read_vreg(insn.rn, 128)
        lanes = []
        for i in range(nlanes):
            lo, hi = i * src_bits, (i + 1) * src_bits - 1
            a = z3.Extract(hi, lo, vn)
            shifted = z3.LShR(a, z3.BitVecVal(sh, src_bits))
            lanes.append(z3.Extract(ebits - 1, 0, shifted))
        packed64 = z3.Concat(*reversed(lanes))
        if insn.extra:
            low64 = st.read_vreg(insn.rd, 64)
            st.write_vreg(insn.rd, z3.Concat(packed64, low64))
        else:
            st.write_vreg(insn.rd, packed64)
        st.pc = next_pc
        return [("next", st)]

    # VSSHLL / VUSHLL (Q=0 reads low 64b, Q=1 reads high 64b)
    dst_bits = ebits * 2
    nlanes = 64 // ebits
    vn128 = st.read_vreg(insn.rn, 128)
    src64 = z3.Extract(127, 64, vn128) if insn.extra else z3.Extract(63, 0, vn128)
    lanes = []
    for i in range(nlanes):
        lo, hi = i * ebits, (i + 1) * ebits - 1
        a = z3.Extract(hi, lo, src64)
        ext = z3.SignExt(ebits, a) if op == "VSSHLL" else z3.ZeroExt(ebits, a)
        lanes.append(ext << z3.BitVecVal(sh, dst_bits) if sh else ext)
    st.write_vreg(insn.rd, z3.Concat(*reversed(lanes)))
    st.pc = next_pc
    return [("next", st)]


def step_fp16_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one FP16 or NEON shift-insert/accumulate/narrow/long instruction symbolically."""
    op = insn.op
    if op not in FP16_EXT_OPS:
        return None
    next_pc = st.pc + 4

    if op in ("VSLI", "VSRI", "VSSRA", "VUSRA", "VSHRN", "VSSHLL", "VUSHLL"):
        return _step_vector_shift(st, insn, next_pc)

    # Vector FP16 SIMD (.4H / .8H)
    if op.startswith("VF") or op in ("VSCVTF_H", "VUCVTF_H"):
        vbits = insn.extra * 8
        nlanes = vbits // 16
        vn = st.read_vreg(insn.rn, vbits)
        has_rm = op in (
            "VFADD_H", "VFSUB_H", "VFMUL_H", "VFDIV_H", "VFMLA_H", "VFMLS_H",
            "VFMAX_H", "VFMIN_H", "VFCMEQ_H", "VFCMGT_H", "VFCMGE_H",
        )
        vm = st.read_vreg(insn.rm, vbits) if has_rm else None
        vd = st.read_vreg(insn.rd, vbits) if op in ("VFMLA_H", "VFMLS_H") else None
        lanes: List[z3.BitVecRef] = []
        for i in range(nlanes):
            lo, hi = i * 16, (i + 1) * 16 - 1
            a_l = z3.Extract(hi, lo, vn)
            b_l = z3.Extract(hi, lo, vm) if vm is not None else None
            d_l = z3.Extract(hi, lo, vd) if vd is not None else None
            lanes.append(_vfp16_lane(op, a_l, b_l, d_l))
        st.write_vreg(insn.rd, z3.Concat(*reversed(lanes)))
        st.pc = next_pc
        return [("next", st)]

    # Scalar FP16
    sort = z3.Float16()
    rne = z3.RNE()
    if op == "FMOV_H":
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, 16))
    elif op == "FABS_H":
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, 16) & _bv16(0x7FFF))
    elif op == "FNEG_H":
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, 16) ^ _bv16(0x8000))
    elif op == "FSQRT_H":
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        st.write_vreg(insn.rd, _canon_bits(z3.fpSqrt(rne, a), 2))
    elif op in ("FRINTN_H", "FRINTP_H", "FRINTM_H", "FRINTZ_H", "FRINTA_H"):
        rm_map = {
            "FRINTN_H": z3.RNE(), "FRINTP_H": z3.RTP(), "FRINTM_H": z3.RTN(),
            "FRINTZ_H": z3.RTZ(), "FRINTA_H": z3.RNA(),
        }
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        st.write_vreg(insn.rd, _canon_bits(z3.fpRoundToIntegral(rm_map[op], a), 2))
    elif op == "FCVT_H":
        src_nb, dst_nb = insn.size, insn.extra
        a = z3.fpBVToFP(st.read_vreg(insn.rn, src_nb * 8), _fp_sort(src_nb))
        st.write_vreg(insn.rd, _canon_bits(z3.fpToFP(rne, a, _fp_sort(dst_nb)), dst_nb))
    elif op in ("FADD_H", "FSUB_H", "FMUL_H", "FDIV_H"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        b = z3.fpBVToFP(st.read_vreg(insn.rm, 16), sort)
        fn_map = {
            "FADD_H": z3.fpAdd, "FSUB_H": z3.fpSub,
            "FMUL_H": z3.fpMul, "FDIV_H": z3.fpDiv,
        }
        st.write_vreg(insn.rd, _canon_bits(fn_map[op](rne, a, b), 2))
    elif op in ("FMAX_H", "FMIN_H", "FMAXNM_H", "FMINNM_H"):
        st.write_vreg(
            insn.rd, _fp16_minmax(op, st.read_vreg(insn.rn, 16), st.read_vreg(insn.rm, 16))
        )
    elif op in ("FMADD_H", "FMSUB_H", "FNMADD_H", "FNMSUB_H"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        b = z3.fpBVToFP(st.read_vreg(insn.rm, 16), sort)
        c = z3.fpBVToFP(st.read_vreg(insn.ra, 16), sort)
        if op == "FMADD_H":
            r = z3.fpFMA(rne, a, b, c)
        elif op == "FMSUB_H":
            r = z3.fpFMA(rne, z3.fpNeg(a), b, c)
        elif op == "FNMADD_H":
            r = z3.fpFMA(rne, z3.fpNeg(a), b, z3.fpNeg(c))
        else:
            r = z3.fpFMA(rne, a, b, z3.fpNeg(c))
        st.write_vreg(insn.rd, _canon_bits(r, 2))
    elif op in ("FCMP_H", "FCMP_HZ"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        b = (
            z3.fpZero(sort, False)
            if op == "FCMP_HZ"
            else z3.fpBVToFP(st.read_vreg(insn.rm, 16), sort)
        )
        unord = z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b))
        st.n = z3.And(z3.Not(unord), z3.fpLT(a, b))
        st.z = z3.And(z3.Not(unord), z3.fpEQ(a, b))
        st.c = z3.Or(unord, z3.fpGEQ(a, b))
        st.v = unord
    elif op == "FCSEL_H":
        cond_expr = eval_cond(st, insn.cond)
        st.write_vreg(
            insn.rd, z3.If(cond_expr, st.read_vreg(insn.rn, 16), st.read_vreg(insn.rm, 16))
        )
    elif op in ("SCVTF_H", "UCVTF_H"):
        iv = st.read_reg(insn.rn, insn.sf)
        fp_v = z3.fpToFP(rne, iv, sort) if op == "SCVTF_H" else z3.fpToFPUnsigned(rne, iv, sort)
        st.write_vreg(insn.rd, _canon_bits(fp_v, 2))
    elif op in ("FCVTZS_H", "FCVTZU_H"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, 16), sort)
        w_int = 64 if insn.sf else 32
        st.write_reg(insn.rd, _fp16_to_int(a, w_int, signed=(op == "FCVTZS_H")), insn.sf)
    else:
        return None
    st.pc = next_pc
    return [("next", st)]


decode_ext_insn = decode_fp16_ext
step_ext_insn = step_fp16_ext
