"""ARMv8 IEEE-754 scalar & SIMD vector floating-point (Float32/Float64) ISA plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64, eval_cond
from obj_loader import FuncImage, Reloc

FP_EXT_OPS = frozenset({
    "FADD", "FSUB", "FMUL", "FDIV", "FMAX", "FMIN", "FMAXNM", "FMINNM",
    "FMADD", "FMSUB", "FNMADD", "FNMSUB",
    "FMOV_V", "FABS", "FNEG", "FSQRT", "FCVT",
    "FRINTN", "FRINTP", "FRINTM", "FRINTZ", "FRINTA",
    "FCMP", "FCMP_Z", "FCSEL",
    "SCVTF", "UCVTF", "FCVTZS", "FCVTZU",
    # Vector FP SIMD (.2S / .4S / .2D)
    "VFADD", "VFSUB", "VFMUL", "VFDIV", "VFMLA", "VFMLS",
    "VFMAX", "VFMIN", "VFABS", "VFNEG", "VFSQRT",
    "VFCMEQ", "VFCMGT", "VFCMGE",
    "VSCVTF", "VUCVTF", "VFCVTZS", "VFCVTZU",
})

_FP2_OPCODES = {
    0: "FMUL", 1: "FDIV", 2: "FADD", 3: "FSUB",
    4: "FMAX", 5: "FMIN", 6: "FMAXNM", 7: "FMINNM",
}
_FP3_OPCODES = {(0, 0): "FMADD", (0, 1): "FMSUB", (1, 0): "FNMADD", (1, 1): "FNMSUB"}
_FP1_OPCODES = {
    0: "FMOV_V", 1: "FABS", 2: "FNEG", 3: "FSQRT",
    8: "FRINTN", 9: "FRINTP", 10: "FRINTM", 11: "FRINTZ", 12: "FRINTA",
}
_VFP3_OPCODES = {
    (0, 0, 0x1A): "VFADD",
    (0, 1, 0x1A): "VFSUB",
    (1, 0, 0x1B): "VFMUL",
    (1, 0, 0x1F): "VFDIV",
    (0, 0, 0x19): "VFMLA",
    (0, 1, 0x19): "VFMLS",
    (0, 0, 0x1E): "VFMAX",
    (0, 1, 0x1E): "VFMIN",
    (0, 0, 0x1C): "VFCMEQ",
    (1, 1, 0x1C): "VFCMGT",
    (1, 0, 0x1C): "VFCMGE",
}
_VFP2_OPCODES = {
    (0, 1, 0, 0x1F): "VFABS",
    (1, 1, 0, 0x1F): "VFNEG",
    (1, 1, 1, 0x1F): "VFSQRT",
    (0, 0, 1, 0x1B): "VSCVTF",
    (1, 0, 1, 0x1B): "VUCVTF",
    (0, 1, 1, 0x17): "VFCVTZS",
    (1, 1, 1, 0x17): "VFCVTZU",
}


def _fp_sort(nbytes: int) -> z3.FPSortRef:
    return z3.Float64() if nbytes == 8 else z3.Float32()


def _canon_fp_bits(fp_val: z3.FPRef, nbytes: int) -> z3.BitVecRef:
    """Convert IEEE-754 Z3 FP to exact bit-vector with ARM64 default quiet NaN."""
    qnan = bv64(0x7FF8000000000000) if nbytes == 8 else bv32(0x7FC00000)
    raw = z3.fpToIEEEBV(fp_val)
    return z3.simplify(z3.If(z3.fpIsNaN(fp_val), qnan, raw))


def _fcvt_to_int(x: z3.FPRef, sort: z3.FPSortRef, w_int: int, signed: bool) -> z3.BitVecRef:
    """Convert IEEE-754 FP to signed/unsigned int with ARM64 RTZ NaN/overflow saturation."""
    int_sort = z3.BitVecSort(w_int)
    zero_i = z3.BitVecVal(0, w_int)
    if signed:
        hi_fp = z3.FPVal(float(1 << (w_int - 1)), sort)
        lo_fp = z3.FPVal(-float(1 << (w_int - 1)), sort)
        max_i = z3.BitVecVal((1 << (w_int - 1)) - 1, w_int)
        min_i = z3.BitVecVal(1 << (w_int - 1), w_int)
        conv = z3.fpToSBV(z3.RTZ(), x, int_sort)
        return z3.simplify(z3.If(
            z3.fpIsNaN(x), zero_i,
            z3.If(z3.fpGEQ(x, hi_fp), max_i, z3.If(z3.fpLEQ(x, lo_fp), min_i, conv)),
        ))
    hi_fp = z3.FPVal(float(1 << w_int), sort)
    max_u = z3.BitVecVal((1 << w_int) - 1, w_int)
    conv = z3.fpToUBV(z3.RTZ(), x, int_sort)
    return z3.simplify(z3.If(
        z3.Or(z3.fpIsNaN(x), z3.fpLEQ(x, z3.fpZero(sort, False))),
        zero_i,
        z3.If(z3.fpGEQ(x, hi_fp), max_u, conv),
    ))


def _vfp_lane(op: str, a_b: z3.BitVecRef, b_b: Optional[z3.BitVecRef],
              d_b: Optional[z3.BitVecRef], nb: int) -> z3.BitVecRef:
    """Compute one Float32/Float64 vector SIMD lane."""
    nbits = nb * 8
    sort = _fp_sort(nb)
    rne = z3.RNE()
    if op == "VFABS":
        return a_b & (bv64(0x7FFFFFFFFFFFFFFF) if nb == 8 else bv32(0x7FFFFFFF))
    if op == "VFNEG":
        return a_b ^ (bv64(0x8000000000000000) if nb == 8 else bv32(0x80000000))
    if op in ("VSCVTF", "VUCVTF"):
        fp_v = z3.fpToFP(rne, a_b, sort) if op == "VSCVTF" else z3.fpToFPUnsigned(rne, a_b, sort)
        return _canon_fp_bits(fp_v, nb)
    a = z3.fpBVToFP(a_b, sort)
    if op == "VFSQRT":
        return _canon_fp_bits(z3.fpSqrt(rne, a), nb)
    if op in ("VFCVTZS", "VFCVTZU"):
        return _fcvt_to_int(a, sort, nbits, signed=(op == "VFCVTZS"))
    assert b_b is not None
    b = z3.fpBVToFP(b_b, sort)
    if op == "VFADD":
        return _canon_fp_bits(z3.fpAdd(rne, a, b), nb)
    if op == "VFSUB":
        return _canon_fp_bits(z3.fpSub(rne, a, b), nb)
    if op == "VFMUL":
        return _canon_fp_bits(z3.fpMul(rne, a, b), nb)
    if op == "VFDIV":
        return _canon_fp_bits(z3.fpDiv(rne, a, b), nb)
    if op in ("VFMLA", "VFMLS"):
        assert d_b is not None
        c = z3.fpBVToFP(d_b, sort)
        r = z3.fpFMA(rne, a if op == "VFMLA" else z3.fpNeg(a), b, c)
        return _canon_fp_bits(r, nb)
    if op in ("VFMAX", "VFMIN"):
        qnan = bv64(0x7FF8000000000000) if nb == 8 else bv32(0x7FC00000)
        is_nan = z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b))
        both_zero = z3.And(z3.fpIsZero(a), z3.fpIsZero(b))
        pos0 = z3.fpToIEEEBV(z3.fpZero(sort, False))
        neg0 = z3.fpToIEEEBV(z3.fpZero(sort, True))
        if op == "VFMAX":
            nonneg = z3.Or(z3.Not(z3.fpIsNegative(a)), z3.Not(z3.fpIsNegative(b)))
            z_res = z3.If(nonneg, pos0, neg0)
            sel = z3.If(z3.fpGT(a, b), a_b, b_b)
            return z3.simplify(z3.If(is_nan, qnan, z3.If(both_zero, z_res, sel)))
        neg = z3.Or(z3.fpIsNegative(a), z3.fpIsNegative(b))
        z_res = z3.If(neg, neg0, pos0)
        sel = z3.If(z3.fpLT(a, b), a_b, b_b)
        return z3.simplify(z3.If(is_nan, qnan, z3.If(both_zero, z_res, sel)))
    ones = z3.BitVecVal((1 << nbits) - 1, nbits)
    zeros = z3.BitVecVal(0, nbits)
    if op == "VFCMEQ":
        return z3.simplify(z3.If(z3.fpEQ(a, b), ones, zeros))
    if op == "VFCMGT":
        return z3.simplify(z3.If(z3.fpGT(a, b), ones, zeros))
    return z3.simplify(z3.If(z3.fpGEQ(a, b), ones, zeros))


def decode_fp_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8 scalar IEEE-754 FP arithmetic, compare, select, and int conversions."""
    # FP 2-source: FMUL, FDIV, FADD, FSUB (ftype 0=S, 1=D)
    if (w & 0xFF200C00) == 0x1E200800:
        ftype = (w >> 22) & 3
        op = _FP2_OPCODES.get((w >> 12) & 0xF)
        if ftype in (0, 1) and op is not None:
            return Insn(
                op=op, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=(8 if ftype else 4), raw=w,
            )

    # FP 3-source: FMADD, FMSUB, FNMADD, FNMSUB
    if (w & 0xFF000000) == 0x1F000000:
        ftype = (w >> 22) & 3
        if ftype in (0, 1):
            o1 = (w >> 21) & 1
            o0 = (w >> 15) & 1
            return Insn(
                op=_FP3_OPCODES[(o1, o0)], rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                rm=(w >> 16) & 0x1F, ra=(w >> 10) & 0x1F, size=(8 if ftype else 4), raw=w,
            )

    # FP 1-source: FMOV, FABS, FNEG, FSQRT, FCVT (S<->D)
    if (w & 0xFF207C00) == 0x1E204000:
        ftype = (w >> 22) & 3
        opc = (w >> 15) & 0x3F
        if ftype in (0, 1):
            if opc in _FP1_OPCODES:
                return Insn(
                    op=_FP1_OPCODES[opc], rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                    size=(8 if ftype else 4), raw=w,
                )
            if (ftype == 0 and opc == 5) or (ftype == 1 and opc == 4):
                return Insn(
                    op="FCVT", rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                    size=(4 if ftype == 0 else 8), extra=(8 if opc == 5 else 4), raw=w,
                )

    # FP Compare: FCMP / FCMP #0.0
    if (w & 0xFF20FC07) == 0x1E202000:
        ftype = (w >> 22) & 3
        if ftype in (0, 1) and ((w >> 4) & 1) == 0:
            is_zero = bool((w >> 3) & 1)
            return Insn(
                op="FCMP_Z" if is_zero else "FCMP", rn=(w >> 5) & 0x1F,
                rm=(w >> 16) & 0x1F, size=(8 if ftype else 4), raw=w,
            )

    # FP Conditional Select: FCSEL
    if (w & 0xFF200C00) == 0x1E200C00:
        ftype = (w >> 22) & 3
        if ftype in (0, 1):
            return Insn(
                op="FCSEL", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                cond=(w >> 12) & 0xF, size=(8 if ftype else 4), raw=w,
            )

    # Int <-> FP Conversions: SCVTF, UCVTF, FCVTZS, FCVTZU
    conv_map = {
        0x1E220000: "SCVTF",
        0x1E230000: "UCVTF",
        0x1E380000: "FCVTZS",
        0x1E390000: "FCVTZU",
    }
    cop = conv_map.get(w & 0x7F3FFC00)
    if cop is not None:
        ftype = (w >> 22) & 3
        if ftype in (0, 1):
            return Insn(
                op=cop, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=(8 if ftype else 4), raw=w,
            )

    # Vector FP 3-Same: VFADD, VFSUB, VFMUL, VFDIV, VFMLA, VFMLS, VFMAX, VFMIN, VFCMEQ/GT/GE
    if (w & 0x9F200400) == 0x0E200400:
        q = (w >> 30) & 1
        u = (w >> 29) & 1
        o2 = (w >> 23) & 1
        sz = (w >> 22) & 1
        op5 = (w >> 11) & 0x1F
        vop = _VFP3_OPCODES.get((u, o2, op5))
        if vop is not None and not (q == 0 and sz == 1):
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=(8 if sz else 4), extra=(16 if q else 8), raw=w,
            )

    # Vector FP 2-Reg Misc: VFABS, VFNEG, VFSQRT, VSCVTF, VUCVTF, VFCVTZS, VFCVTZU
    if (w & 0x9F3E0C00) == 0x0E200800:
        q = (w >> 30) & 1
        u = (w >> 29) & 1
        o2 = (w >> 23) & 1
        sz = (w >> 22) & 1
        b16 = (w >> 16) & 1
        op5 = (w >> 11) & 0x1F
        vop = _VFP2_OPCODES.get((u, o2, b16, op5))
        if vop is not None and not (q == 0 and sz == 1):
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=(8 if sz else 4), extra=(16 if q else 8), raw=w,
            )

    return None


def step_fp_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one scalar IEEE-754 FP instruction symbolically."""
    op = insn.op
    if op not in FP_EXT_OPS:
        return None
    next_pc = st.pc + 4
    nb = insn.size
    nbits = nb * 8
    sort = _fp_sort(nb)
    rne = z3.RNE()

    if op == "FMOV_V":
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, nbits))
        st.pc = next_pc
        return [("next", st)]

    if op == "FABS":
        mask = bv64(0x7FFFFFFFFFFFFFFF) if nb == 8 else bv32(0x7FFFFFFF)
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, nbits) & mask)
        st.pc = next_pc
        return [("next", st)]

    if op == "FNEG":
        sbit = bv64(0x8000000000000000) if nb == 8 else bv32(0x80000000)
        st.write_vreg(insn.rd, st.read_vreg(insn.rn, nbits) ^ sbit)
        st.pc = next_pc
        return [("next", st)]

    if op == "FSQRT":
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        st.write_vreg(insn.rd, _canon_fp_bits(z3.fpSqrt(rne, a), nb))
        st.pc = next_pc
        return [("next", st)]
    if op in ("FRINTN", "FRINTP", "FRINTM", "FRINTZ", "FRINTA"):
        rm_map = {
            "FRINTN": z3.RNE(), "FRINTP": z3.RTP(), "FRINTM": z3.RTN(),
            "FRINTZ": z3.RTZ(), "FRINTA": z3.RNA(),
        }
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        st.write_vreg(insn.rd, _canon_fp_bits(z3.fpRoundToIntegral(rm_map[op], a), nb))
        st.pc = next_pc
        return [("next", st)]


    if op == "FCVT":
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        dst_nb = insn.extra
        res = z3.fpToFP(rne, a, _fp_sort(dst_nb))
        st.write_vreg(insn.rd, _canon_fp_bits(res, dst_nb))
        st.pc = next_pc
        return [("next", st)]

    if op in ("FADD", "FSUB", "FMUL", "FDIV"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        b = z3.fpBVToFP(st.read_vreg(insn.rm, nbits), sort)
        if op == "FADD":
            r = z3.fpAdd(rne, a, b)
        elif op == "FSUB":
            r = z3.fpSub(rne, a, b)
        elif op == "FMUL":
            r = z3.fpMul(rne, a, b)
        else:
            r = z3.fpDiv(rne, a, b)
        st.write_vreg(insn.rd, _canon_fp_bits(r, nb))
        st.pc = next_pc
        return [("next", st)]
    if op in ("FMAX", "FMIN", "FMAXNM", "FMINNM"):
        a_b = st.read_vreg(insn.rn, nbits)
        b_b = st.read_vreg(insn.rm, nbits)
        a = z3.fpBVToFP(a_b, sort)
        b = z3.fpBVToFP(b_b, sort)
        qnan = bv64(0x7FF8000000000000) if nb == 8 else bv32(0x7FC00000)
        pos0 = z3.fpToIEEEBV(z3.fpZero(sort, False))
        neg0 = z3.fpToIEEEBV(z3.fpZero(sort, True))
        both_zero = z3.And(z3.fpIsZero(a), z3.fpIsZero(b))
        is_max = op in ("FMAX", "FMAXNM")
        z_res = (
            z3.If(z3.Or(z3.Not(z3.fpIsNegative(a)), z3.Not(z3.fpIsNegative(b))), pos0, neg0)
            if is_max
            else z3.If(z3.Or(z3.fpIsNegative(a), z3.fpIsNegative(b)), neg0, pos0)
        )
        cmp_sel = z3.If(z3.fpGT(a, b) if is_max else z3.fpLT(a, b), a_b, b_b)
        core = z3.If(both_zero, z_res, cmp_sel)
        if op in ("FMAXNM", "FMINNM"):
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
        st.write_vreg(insn.rd, z3.simplify(res))
        st.pc = next_pc
        return [("next", st)]


    if op in ("FMADD", "FMSUB", "FNMADD", "FNMSUB"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        b = z3.fpBVToFP(st.read_vreg(insn.rm, nbits), sort)
        c = z3.fpBVToFP(st.read_vreg(insn.ra, nbits), sort)
        if op == "FMADD":
            r = z3.fpFMA(rne, a, b, c)
        elif op == "FMSUB":
            r = z3.fpFMA(rne, z3.fpNeg(a), b, c)
        elif op == "FNMADD":
            r = z3.fpFMA(rne, z3.fpNeg(a), b, z3.fpNeg(c))
        else:
            r = z3.fpFMA(rne, a, b, z3.fpNeg(c))
        st.write_vreg(insn.rd, _canon_fp_bits(r, nb))
        st.pc = next_pc
        return [("next", st)]

    if op in ("FCMP", "FCMP_Z"):
        a = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        b = (
            z3.fpZero(sort, False)
            if op == "FCMP_Z"
            else z3.fpBVToFP(st.read_vreg(insn.rm, nbits), sort)
        )
        unord = z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b))
        st.n = z3.And(z3.Not(unord), z3.fpLT(a, b))
        st.z = z3.And(z3.Not(unord), z3.fpEQ(a, b))
        st.c = z3.Or(unord, z3.fpGEQ(a, b))
        st.v = unord
        st.pc = next_pc
        return [("next", st)]

    if op == "FCSEL":
        cond_expr = eval_cond(st, insn.cond)
        t_v = st.read_vreg(insn.rn, nbits)
        f_v = st.read_vreg(insn.rm, nbits)
        st.write_vreg(insn.rd, z3.If(cond_expr, t_v, f_v))
        st.pc = next_pc
        return [("next", st)]

    if op in ("SCVTF", "UCVTF"):
        iv = st.read_reg(insn.rn, insn.sf)
        fp_v = z3.fpToFP(rne, iv, sort) if op == "SCVTF" else z3.fpToFPUnsigned(rne, iv, sort)
        st.write_vreg(insn.rd, _canon_fp_bits(fp_v, nb))
        st.pc = next_pc
        return [("next", st)]

    if op in ("FCVTZS", "FCVTZU"):
        w_int = 64 if insn.sf else 32
        x = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        res = _fcvt_to_int(x, sort, w_int, signed=(op == "FCVTZS"))
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op.startswith("VF") or op in ("VSCVTF", "VUCVTF"):
        vbytes = insn.extra
        vbits = vbytes * 8
        lanes = vbytes // nb
        va = st.read_vreg(insn.rn, vbits)
        is_unary = op in ("VFABS", "VFNEG", "VFSQRT", "VSCVTF", "VUCVTF", "VFCVTZS", "VFCVTZU")
        vb = None if is_unary else st.read_vreg(insn.rm, vbits)
        vd = st.read_vreg(insn.rd, vbits) if op in ("VFMLA", "VFMLS") else None
        out_lanes = []
        for i in range(lanes):
            lo, hi = i * nbits, (i + 1) * nbits - 1
            a_l = z3.Extract(hi, lo, va)
            b_l = None if vb is None else z3.Extract(hi, lo, vb)
            d_l = None if vd is None else z3.Extract(hi, lo, vd)
            out_lanes.append(_vfp_lane(op, a_l, b_l, d_l, nb))
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_lanes)))
        st.pc = next_pc
        return [("next", st)]

    return None


decode_ext_insn = decode_fp_ext
step_ext_insn = step_fp_ext
