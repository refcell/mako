"""ARMv8 IEEE-754 scalar floating-point (Float32/Float64) ISA plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64, eval_cond
from obj_loader import FuncImage, Reloc

FP_EXT_OPS = frozenset({
    "FADD", "FSUB", "FMUL", "FDIV",
    "FMADD", "FMSUB", "FNMADD", "FNMSUB",
    "FMOV_V", "FABS", "FNEG", "FSQRT", "FCVT",
    "FCMP", "FCMP_Z", "FCSEL",
    "SCVTF", "UCVTF", "FCVTZS", "FCVTZU",
})

_FP2_OPCODES = {0: "FMUL", 1: "FDIV", 2: "FADD", 3: "FSUB"}
_FP3_OPCODES = {(0, 0): "FMADD", (0, 1): "FMSUB", (1, 0): "FNMADD", (1, 1): "FNMSUB"}
_FP1_OPCODES = {0: "FMOV_V", 1: "FABS", 2: "FNEG", 3: "FSQRT"}


def _fp_sort(nbytes: int) -> z3.FPSortRef:
    return z3.Float64() if nbytes == 8 else z3.Float32()


def _canon_fp_bits(fp_val: z3.FPRef, nbytes: int) -> z3.BitVecRef:
    """Convert IEEE-754 Z3 FP to exact bit-vector with ARM64 default quiet NaN."""
    qnan = bv64(0x7FF8000000000000) if nbytes == 8 else bv32(0x7FC00000)
    raw = z3.fpToIEEEBV(fp_val)
    return z3.simplify(z3.If(z3.fpIsNaN(fp_val), qnan, raw))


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
        int_sort = z3.BitVecSort(w_int)
        zero_i = z3.BitVecVal(0, w_int)
        x = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), sort)
        if op == "FCVTZS":
            hi_fp = z3.FPVal(float(1 << (w_int - 1)), sort)
            lo_fp = z3.FPVal(-float(1 << (w_int - 1)), sort)
            max_i = z3.BitVecVal((1 << (w_int - 1)) - 1, w_int)
            min_i = z3.BitVecVal(1 << (w_int - 1), w_int)
            conv = z3.fpToSBV(z3.RTZ(), x, int_sort)
            res = z3.If(
                z3.fpIsNaN(x), zero_i,
                z3.If(z3.fpGEQ(x, hi_fp), max_i, z3.If(z3.fpLEQ(x, lo_fp), min_i, conv)),
            )
        else:
            hi_fp = z3.FPVal(float(1 << w_int), sort)
            max_u = z3.BitVecVal((1 << w_int) - 1, w_int)
            conv = z3.fpToUBV(z3.RTZ(), x, int_sort)
            res = z3.If(
                z3.Or(z3.fpIsNaN(x), z3.fpLEQ(x, z3.fpZero(sort, False))),
                zero_i,
                z3.If(z3.fpGEQ(x, hi_fp), max_u, conv),
            )
        st.write_reg(insn.rd, z3.simplify(res), insn.sf)
        st.pc = next_pc
        return [("next", st)]

    return None


decode_ext_insn = decode_fp_ext
step_ext_insn = step_fp_ext
