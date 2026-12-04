"""ARMv8.0/v8.2/v8.5 directed FP-to-integer & FRINTI/X/32/64 ISA plugin (48 opcodes)."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64
from obj_loader import FuncImage, Reloc

FP_CVT_EXT_OPS = frozenset({
    # Scalar FP32/FP64 -> signed/unsigned int (8)
    "FCVTAS", "FCVTAU", "FCVTMS", "FCVTMU",
    "FCVTNS", "FCVTNU", "FCVTPS", "FCVTPU",
    # Scalar FP16 -> signed/unsigned int (8)
    "FCVTAS_H", "FCVTAU_H", "FCVTMS_H", "FCVTMU_H",
    "FCVTNS_H", "FCVTNU_H", "FCVTPS_H", "FCVTPU_H",
    # Vector FP32/FP64 -> signed/unsigned int (8)
    "VFCVTAS", "VFCVTAU", "VFCVTMS", "VFCVTMU",
    "VFCVTNS", "VFCVTNU", "VFCVTPS", "VFCVTPU",
    # Vector FP16 -> signed/unsigned int (8)
    "VFCVTAS_H", "VFCVTAU_H", "VFCVTMS_H", "VFCVTMU_H",
    "VFCVTNS_H", "VFCVTNU_H", "VFCVTPS_H", "VFCVTPU_H",
    # Scalar & vector FRINTI / FRINTX (8)
    "FRINTI", "FRINTX", "FRINTI_H", "FRINTX_H",
    "VFRINTI", "VFRINTX", "VFRINTI_H", "VFRINTX_H",
    # ARMv8.5 FEAT_FRINTTS scalar & vector (8)
    "FRINT32Z", "FRINT32X", "FRINT64Z", "FRINT64X",
    "VFRINT32Z", "VFRINT32X", "VFRINT64Z", "VFRINT64X",
})

_SCALAR_CVT_MAP = {
    0x1E200000: "FCVTNS",
    0x1E210000: "FCVTNU",
    0x1E240000: "FCVTAS",
    0x1E250000: "FCVTAU",
    0x1E280000: "FCVTPS",
    0x1E290000: "FCVTPU",
    0x1E300000: "FCVTMS",
    0x1E310000: "FCVTMU",
}

_SCALAR_FRINT_MAP = {
    14: "FRINTX",
    15: "FRINTI",
    16: "FRINT32Z",
    17: "FRINT32X",
    18: "FRINT64Z",
    19: "FRINT64X",
}

_VFP_MISC_MAP = {
    (0, 0, 0x19): "VFCVTAS",
    (1, 0, 0x19): "VFCVTAU",
    (0, 0, 0x17): "VFCVTMS",
    (1, 0, 0x17): "VFCVTMU",
    (0, 0, 0x15): "VFCVTNS",
    (1, 0, 0x15): "VFCVTNU",
    (0, 1, 0x15): "VFCVTPS",
    (1, 1, 0x15): "VFCVTPU",
    (1, 1, 0x13): "VFRINTI",
    (1, 0, 0x13): "VFRINTX",
    (0, 0, 0x1D): "VFRINT32Z",
    (1, 0, 0x1D): "VFRINT32X",
    (0, 0, 0x1F): "VFRINT64Z",
    (1, 0, 0x1F): "VFRINT64X",
}

_VFP16_MISC_MAP = {
    k: f"{v}_H" for k, v in _VFP_MISC_MAP.items() if "32" not in v and "64" not in v
}


def _fp_sort(nb: int) -> z3.FPSortRef:
    if nb == 2:
        return z3.Float16()
    return z3.Float64() if nb == 8 else z3.Float32()


def _canon_fp_bits(fp_val: z3.FPRef, nb: int) -> z3.BitVecRef:
    if nb == 2:
        qnan = z3.BitVecVal(0x7E00, 16)
    elif nb == 8:
        qnan = bv64(0x7FF8000000000000)
    else:
        qnan = bv32(0x7FC00000)
    return z3.simplify(z3.If(z3.fpIsNaN(fp_val), qnan, z3.fpToIEEEBV(fp_val)))


def _rm_for_cvt(base_op: str) -> Tuple[z3.FPRMRef, bool]:
    """Return (Z3 rounding mode, is_signed) for FCVT{A,M,N,P}{S,U}."""
    stem = base_op[:-2] if base_op.endswith("_H") else base_op
    if stem.startswith("V"):
        stem = stem[1:]
    mode_ch = stem[4]
    signed = stem[5] == "S"
    rm_map = {"A": z3.RNA(), "M": z3.RTN(), "N": z3.RNE(), "P": z3.RTP()}
    return rm_map[mode_ch], signed


def _fcvt_rm_to_int(
    x: z3.FPRef, nb: int, w_int: int, signed: bool, rm: z3.FPRMRef
) -> z3.BitVecRef:
    """Exact ARMv8 directed-rounding FP-to-integer with NaN->0 and saturation."""
    sort = _fp_sort(nb)
    int_sort = z3.BitVecSort(w_int)
    zero_i = z3.BitVecVal(0, w_int)
    xr = z3.fpRoundToIntegral(rm, x)
    pos_inf = z3.And(z3.fpIsInf(x), z3.Not(z3.fpIsNegative(x)))
    neg_inf = z3.And(z3.fpIsInf(x), z3.fpIsNegative(x))
    if signed:
        max_i = z3.BitVecVal((1 << (w_int - 1)) - 1, w_int)
        min_i = z3.BitVecVal(1 << (w_int - 1), w_int)
        conv = z3.fpToSBV(z3.RTZ(), xr, int_sort)
        if nb == 2 and w_int > 16:
            return z3.simplify(
                z3.If(
                    z3.fpIsNaN(x),
                    zero_i,
                    z3.If(pos_inf, max_i, z3.If(neg_inf, min_i, conv)),
                )
            )
        hi_fp = z3.FPVal(float(1 << (w_int - 1)), sort)
        lo_fp = z3.FPVal(-float(1 << (w_int - 1)), sort)
        return z3.simplify(
            z3.If(
                z3.fpIsNaN(x),
                zero_i,
                z3.If(z3.fpGEQ(xr, hi_fp), max_i, z3.If(z3.fpLEQ(xr, lo_fp), min_i, conv)),
            )
        )
    max_u = z3.BitVecVal((1 << w_int) - 1, w_int)
    conv = z3.fpToUBV(z3.RTZ(), xr, int_sort)
    zero_fp = z3.fpZero(sort, False)
    if nb == 2:
        return z3.simplify(
            z3.If(
                z3.Or(z3.fpIsNaN(x), z3.fpLEQ(xr, zero_fp)),
                zero_i,
                z3.If(pos_inf, max_u, conv),
            )
        )
    hi_fp = z3.FPVal(float(1 << w_int), sort)
    return z3.simplify(
        z3.If(
            z3.Or(z3.fpIsNaN(x), z3.fpLEQ(xr, zero_fp)),
            zero_i,
            z3.If(z3.fpGEQ(xr, hi_fp), max_u, conv),
        )
    )


def _frint_n_bits(a_b: z3.BitVecRef, nb: int, nbits_lim: int, rm: z3.FPRMRef) -> z3.BitVecRef:
    """ARMv8.5 FEAT_FRINTTS: round to signed nbits_lim-bit integer; NaN/Inf/OOB -> -2^(N-1)."""
    sort = _fp_sort(nb)
    x = z3.fpBVToFP(a_b, sort)
    xr = z3.fpRoundToIntegral(rm, x)
    hi_fp = z3.FPVal(float(1 << (nbits_lim - 1)), sort)
    lo_fp = z3.FPVal(-float(1 << (nbits_lim - 1)), sort)
    lo_bv = z3.fpToIEEEBV(lo_fp)
    oob = z3.Or(z3.fpIsNaN(x), z3.fpIsInf(x), z3.fpGEQ(xr, hi_fp), z3.fpLT(xr, lo_fp))
    return z3.simplify(z3.If(oob, lo_bv, z3.fpToIEEEBV(xr)))


def _lane_eval(op: str, a_b: z3.BitVecRef, nb: int) -> z3.BitVecRef:
    sort = _fp_sort(nb)
    if op in ("VFRINTI", "VFRINTX", "VFRINTI_H", "VFRINTX_H"):
        x = z3.fpBVToFP(a_b, sort)
        return _canon_fp_bits(z3.fpRoundToIntegral(z3.RNE(), x), nb)
    if op == "VFRINT32Z":
        return _frint_n_bits(a_b, nb, 32, z3.RTZ())
    if op == "VFRINT32X":
        return _frint_n_bits(a_b, nb, 32, z3.RNE())
    if op == "VFRINT64Z":
        return _frint_n_bits(a_b, nb, 64, z3.RTZ())
    if op == "VFRINT64X":
        return _frint_n_bits(a_b, nb, 64, z3.RNE())
    rm, signed = _rm_for_cvt(op)
    x = z3.fpBVToFP(a_b, sort)
    return _fcvt_rm_to_int(x, nb, nb * 8, signed, rm)


def decode_fp_cvt_ext(word: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8 scalar/vector directed FP-to-int & FRINTI/X/32/64 instructions."""
    w = word & 0xFFFFFFFF

    # 1. Scalar FP -> Int directed rounding: FCVT{A,M,N,P}{S,U} (FP32/FP64/FP16)
    scop = _SCALAR_CVT_MAP.get(w & 0x7F3FFC00)
    if scop is not None:
        ftype = (w >> 22) & 3
        if ftype in (0, 1):
            return Insn(
                op=scop, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=(8 if ftype else 4), raw=w,
            )
        if ftype == 3:
            return Insn(
                op=f"{scop}_H", sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=2, raw=w,
            )

    # 2. Scalar FP 1-source: FRINTI, FRINTX (FP16/32/64), FRINT32Z/X, FRINT64Z/X (FP32/64)
    if (w & 0xFF207C00) == 0x1E204000:
        opc = (w >> 15) & 0x3F
        ftype = (w >> 22) & 3
        fop = _SCALAR_FRINT_MAP.get(opc)
        if fop is not None:
            if ftype in (0, 1):
                return Insn(
                    op=fop, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                    size=(8 if ftype else 4), raw=w,
                )
            if ftype == 3 and opc in (14, 15):
                return Insn(op=f"{fop}_H", rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=2, raw=w)

    # 3. Vector FP32/FP64 2-Reg Misc: VFCVT{A,M,N,P}{S,U}, VFRINTI/X, VFRINT32/64{Z,X}
    if (w & 0x9F3F0C00) == 0x0E210800:
        q = (w >> 30) & 1
        u = (w >> 29) & 1
        o2 = (w >> 23) & 1
        sz = (w >> 22) & 1
        op5 = (w >> 11) & 0x1F
        vop = _VFP_MISC_MAP.get((u, o2, op5))
        if vop is not None and not (q == 0 and sz == 1):
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=(8 if sz else 4), extra=(16 if q else 8), raw=w,
            )

    # 4. Vector FP16 2-Reg Misc (.4H / .8H): VFCVT{A,M,N,P}{S,U}_H, VFRINTI_H/X_H
    if (w & 0x9F7F0C00) == 0x0E790800:
        q = (w >> 30) & 1
        u = (w >> 29) & 1
        o2 = (w >> 23) & 1
        op5 = (w >> 11) & 0x1F
        vop = _VFP16_MISC_MAP.get((u, o2, op5))
        if vop is not None:
            return Insn(
                op=vop, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=2, extra=(16 if q else 8), raw=w,
            )

    return None


def step_fp_cvt_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one decoded directed FP-to-int or FRINTI/X/32/64 instruction."""
    op = insn.op
    if op not in FP_CVT_EXT_OPS:
        return None
    next_pc = st.pc + 4
    nb = insn.size
    nbits = nb * 8

    # Vector ops
    if op.startswith("VF"):
        vbytes = insn.extra
        vbits = vbytes * 8
        lanes = vbytes // nb
        va = st.read_vreg(insn.rn, vbits)
        out_lanes = [
            _lane_eval(op, z3.Extract((i + 1) * nbits - 1, i * nbits, va), nb)
            for i in range(lanes)
        ]
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_lanes)))
        st.pc = next_pc
        return [("next", st)]

    # Scalar FRINTI / FRINTX / FRINT32* / FRINT64*
    if op.startswith("FRINT"):
        a_b = st.read_vreg(insn.rn, nbits)
        if op in ("FRINTI", "FRINTX", "FRINTI_H", "FRINTX_H"):
            x = z3.fpBVToFP(a_b, _fp_sort(nb))
            res = _canon_fp_bits(z3.fpRoundToIntegral(z3.RNE(), x), nb)
        elif op == "FRINT32Z":
            res = _frint_n_bits(a_b, nb, 32, z3.RTZ())
        elif op == "FRINT32X":
            res = _frint_n_bits(a_b, nb, 32, z3.RNE())
        elif op == "FRINT64Z":
            res = _frint_n_bits(a_b, nb, 64, z3.RTZ())
        else:
            res = _frint_n_bits(a_b, nb, 64, z3.RNE())
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    # Scalar FCVT{A,M,N,P}{S,U}[_H] -> Wd / Xd
    rm, signed = _rm_for_cvt(op)
    w_int = 64 if insn.sf else 32
    x = z3.fpBVToFP(st.read_vreg(insn.rn, nbits), _fp_sort(nb))
    res = _fcvt_rm_to_int(x, nb, w_int, signed, rm)
    st.write_reg(insn.rd, res, insn.sf)
    st.pc = next_pc
    return [("next", st)]


decode_ext_insn = decode_fp_cvt_ext
step_ext_insn = step_fp_cvt_ext
