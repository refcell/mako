"""ARMv8.0/v8.2/v8.3 Scalar-SIMD, Fixed-Point FP/Int (#fbits), & FJCVTZS plugin (63 opcodes)."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, bv64
from obj_loader import FuncImage, Reloc

NEON_SCALAR_OPS = frozenset({
    # ARMv8.3 JavaScript FP-to-int32 conversion (1)
    "FJCVTZS",
    # Scalar GPR <-> FP fixed-point #fbits (8)
    "SCVTF_FIX", "UCVTF_FIX", "FCVTZS_FIX", "FCVTZU_FIX",
    "SCVTF_FIX_H", "UCVTF_FIX_H", "FCVTZS_FIX_H", "FCVTZU_FIX_H",
    # AdvSIMD vector & scalar fixed-point #fbits (8)
    "VSCVTF_FIX", "VUCVTF_FIX", "VFCVTZS_FIX", "VFCVTZU_FIX",
    "SSCVTF_FIX", "SUCVTF_FIX", "SFCVTZS_FIX", "SFCVTZU_FIX",
    # AdvSIMD scalar 3-same (22)
    "S_ADD", "S_SUB", "S_SQADD", "S_UQADD", "S_SQSUB", "S_UQSUB",
    "S_SQDMULH", "S_SQRDMULH",
    "S_CMEQ", "S_CMGE", "S_CMGT", "S_CMHI", "S_CMHS", "S_CMTST",
    "S_SSHL", "S_USHL", "S_SQSHL", "S_UQSHL",
    "S_SRSHL", "S_URSHL", "S_SQRSHL", "S_UQRSHL",
    # AdvSIMD scalar 2-reg misc (7)
    "S_ABS", "S_NEG", "S_SQABS", "S_SQNEG", "S_SQXTN", "S_UQXTN", "S_SQXTUN",
    # AdvSIMD scalar pairwise (6)
    "S_ADDP", "S_FADDP", "S_FMAXP", "S_FMINP", "S_FMAXNMP", "S_FMINNMP",
    # AdvSIMD scalar shift-by-immediate (11)
    "S_SHL", "S_SSHR", "S_USHR", "S_SRSHR", "S_URSHR",
    "S_SSRA", "S_USRA", "S_SRSRA", "S_URSRA", "S_SLI", "S_SRI",
})

_GPR_FIX_MAP = {
    0x02: "SCVTF_FIX",
    0x03: "UCVTF_FIX",
    0x18: "FCVTZS_FIX",
    0x19: "FCVTZU_FIX",
}

_S3SAME_D_ONLY = {
    (0, 0x10): "S_ADD",
    (1, 0x10): "S_SUB",
    (1, 0x11): "S_CMEQ",
    (0, 0x07): "S_CMGE",
    (0, 0x06): "S_CMGT",
    (1, 0x06): "S_CMHI",
    (1, 0x07): "S_CMHS",
    (0, 0x11): "S_CMTST",
    (0, 0x08): "S_SSHL",
    (1, 0x08): "S_USHL",
    (0, 0x0A): "S_SRSHL",
    (1, 0x0A): "S_URSHL",
}

_S3SAME_ALL_SZ = {
    (0, 0x01): "S_SQADD",
    (1, 0x01): "S_UQADD",
    (0, 0x05): "S_SQSUB",
    (1, 0x05): "S_UQSUB",
    (0, 0x09): "S_SQSHL",
    (1, 0x09): "S_UQSHL",
    (0, 0x0B): "S_SQRSHL",
    (1, 0x0B): "S_UQRSHL",
}

_SSHI_LEFT = {
    (0, 0x0A): "S_SHL",
    (1, 0x0A): "S_SLI",
}

_SSHI_RIGHT = {
    (0, 0x00): "S_SSHR",
    (1, 0x00): "S_USHR",
    (0, 0x04): "S_SRSHR",
    (1, 0x04): "S_URSHR",
    (0, 0x02): "S_SSRA",
    (1, 0x02): "S_USRA",
    (0, 0x06): "S_SRSRA",
    (1, 0x06): "S_URSRA",
    (1, 0x08): "S_SRI",
}

_EXACT_INT_FP = z3.FPSort(15, 65)  # Represents every 64-bit signed/unsigned int with zero rounding.


def _fp_sort(nb: int) -> z3.FPSortRef:
    if nb == 2:
        return z3.Float16()
    return z3.Float64() if nb == 8 else z3.Float32()


def _qnan_bv(nb: int) -> z3.BitVecRef:
    if nb == 2:
        return z3.BitVecVal(0x7E00, 16)
    return bv64(0x7FF8000000000000) if nb == 8 else bv32(0x7FC00000)


def _canon_fp_bits(fp_val: z3.FPRef, nb: int) -> z3.BitVecRef:
    return z3.simplify(z3.If(z3.fpIsNaN(fp_val), _qnan_bv(nb), z3.fpToIEEEBV(fp_val)))


def _fp_minmax_pair(
    a_b: z3.BitVecRef, b_b: z3.BitVecRef, nb: int, is_max: bool, is_nm: bool
) -> z3.BitVecRef:
    """Bit-exact ARMv8 FP max/min and maxnm/minnm (with Apple Silicon sNaN quieting parity)."""
    sort = _fp_sort(nb)
    a = z3.fpBVToFP(a_b, sort)
    b = z3.fpBVToFP(b_b, sort)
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
    if is_nm:
        qbit = 9 if nb == 2 else (51 if nb == 8 else 22)
        qmask = z3.BitVecVal(1 << qbit, nb * 8)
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
        res = z3.If(z3.Or(z3.fpIsNaN(a), z3.fpIsNaN(b)), _qnan_bv(nb), core)
    return z3.simplify(res)


def _sat_signed(x_ext: z3.BitVecRef, w: int) -> z3.BitVecRef:
    smin = -(1 << (w - 1))
    smax = (1 << (w - 1)) - 1
    ew = x_ext.size()
    lo_c = z3.BitVecVal(smin & ((1 << ew) - 1), ew)
    hi_c = z3.BitVecVal(smax, ew)
    return z3.If(
        x_ext < lo_c,
        z3.BitVecVal(smin & ((1 << w) - 1), w),
        z3.If(x_ext > hi_c, z3.BitVecVal(smax, w), z3.Extract(w - 1, 0, x_ext)),
    )


def _sat_unsigned(x_ext: z3.BitVecRef, w: int, signed_in: bool = False) -> z3.BitVecRef:
    umax = (1 << w) - 1
    ew = x_ext.size()
    hi_c = z3.BitVecVal(umax, ew)
    if signed_in:
        zero = z3.BitVecVal(0, ew)
        return z3.If(
            x_ext < zero,
            z3.BitVecVal(0, w),
            z3.If(x_ext > hi_c, z3.BitVecVal(umax, w), z3.Extract(w - 1, 0, x_ext)),
        )
    return z3.If(z3.UGT(x_ext, hi_c), z3.BitVecVal(umax, w), z3.Extract(w - 1, 0, x_ext))


def _int_to_fp_fixed(bv_val: z3.BitVecRef, fbits: int, nb: int, signed: bool) -> z3.BitVecRef:
    """Exact ARMv8 FixedToFP(int, fbits, RNE) without double rounding."""
    if signed:
        exact = z3.fpToFP(z3.RNE(), bv_val, _EXACT_INT_FP)
    else:
        exact = z3.fpToFPUnsigned(z3.RNE(), bv_val, _EXACT_INT_FP)
    scale = z3.FPVal(float(2.0 ** (-fbits)), _EXACT_INT_FP)
    scaled = z3.fpMul(z3.RNE(), exact, scale)
    rounded = z3.fpToFP(z3.RNE(), scaled, _fp_sort(nb))
    return _canon_fp_bits(rounded, nb)


def _fp_to_int_fixed(
    fp_bits: z3.BitVecRef, fbits: int, nb: int, int_w: int, signed: bool
) -> z3.BitVecRef:
    """Exact ARMv8 FPToFixed(fp, fbits, RTZ) with NaN->0 and saturation."""
    src_s = _fp_sort(nb)
    wide_s = z3.FPSort(src_s.ebits() + 3, src_s.sbits())
    fp_x = z3.fpBVToFP(fp_bits, src_s)
    fp_w = z3.fpToFP(z3.RNE(), fp_x, wide_s)
    scale = z3.FPVal(float(1 << fbits), wide_s)
    scaled = z3.fpMul(z3.RTZ(), fp_w, scale)
    zero = z3.BitVecVal(0, int_w)
    rtz = z3.fpRoundToIntegral(z3.RTZ(), scaled)
    if signed:
        lo_i = -(1 << (int_w - 1))
        hi_i = (1 << (int_w - 1)) - 1
        lo_bv = z3.BitVecVal(lo_i & ((1 << int_w) - 1), int_w)
        hi_bv = z3.BitVecVal(hi_i, int_w)
        lo_fp = z3.FPVal(float(lo_i), wide_s)
        hi_excl = z3.FPVal(float(1 << (int_w - 1)), wide_s)
        cvt = z3.fpToSBV(z3.RTZ(), rtz, z3.BitVecSort(int_w))
        return z3.If(
            z3.fpIsNaN(fp_x),
            zero,
            z3.If(
                z3.Or(z3.fpIsInf(fp_x), z3.fpLT(rtz, lo_fp), z3.fpGEQ(rtz, hi_excl)),
                z3.If(z3.fpIsNegative(fp_x), lo_bv, hi_bv),
                cvt,
            ),
        )
    hi_bv = z3.BitVecVal((1 << int_w) - 1, int_w)
    hi_excl = z3.FPVal(float(1 << int_w), wide_s)
    zero_fp = z3.FPVal(0.0, wide_s)
    cvt = z3.fpToUBV(z3.RTZ(), rtz, z3.BitVecSort(int_w))
    return z3.If(
        z3.Or(z3.fpIsNaN(fp_x), z3.fpLT(rtz, zero_fp)),
        zero,
        z3.If(
            z3.Or(z3.fpIsInf(fp_x), z3.fpGEQ(rtz, hi_excl)),
            z3.If(z3.fpIsNegative(fp_x), zero, hi_bv),
            cvt,
        ),
    )


def _eval_fjcvtzs(dn_bits: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    """Pure 96-bit QF_BV bit-exact ARMv8.3 FJCVTZS (Wd result, Z exact-in-i32 flag)."""
    sign = z3.Extract(63, 63, dn_bits)
    exp = z3.Extract(62, 52, dn_bits)
    frac = z3.Extract(51, 0, dn_bits)
    is_neg = sign == z3.BitVecVal(1, 1)
    is_pos_zero = dn_bits == bv64(0)
    # Non-zero mod-2^32 bits require unbiased e in [0, 83], i.e., exp in [1023, 1106].
    exp_ok = z3.And(z3.UGE(exp, z3.BitVecVal(1023, 11)), z3.ULE(exp, z3.BitVecVal(1106, 11)))
    e = z3.ZeroExt(85, exp - z3.BitVecVal(1023, 11))  # 96-bit BV in [0, 83] when exp_ok
    sig = z3.Concat(z3.BitVecVal(0, 43), z3.BitVecVal(1, 1), frac)  # 96-bit: 2^52 + frac
    c52 = z3.BitVecVal(52, 96)
    rsh = c52 - e
    lsh = e - c52
    mag = z3.If(z3.ULT(e, c52), z3.LShR(sig, rsh), sig << lsh)
    # Fractional bits dropped iff e < 52 and (sig << (96 - (52 - e))) != 0.
    dropped = z3.If(
        z3.ULT(e, c52),
        (sig << (z3.BitVecVal(96, 96) - rsh)) != z3.BitVecVal(0, 96),
        z3.BoolVal(False),
    )
    mag32 = z3.Extract(31, 0, mag)
    res32 = z3.If(exp_ok, z3.If(is_neg, -mag32, mag32), bv32(0))
    in_i32 = z3.If(
        is_neg,
        z3.ULE(mag, z3.BitVecVal(0x80000000, 96)),
        z3.ULE(mag, z3.BitVecVal(0x7FFFFFFF, 96)),
    )
    z_flag = z3.Or(is_pos_zero, z3.And(exp_ok, z3.Not(dropped), in_i32))
    return res32, z_flag


def _eval_var_shift(
    a: z3.BitVecRef, sh_byte: z3.BitVecRef, signed: bool, rounding: bool, saturating: bool
) -> z3.BitVecRef:
    """Exact ARMv8 AdvSIMD variable shift (SSHL/USHL/SQSHL/UQSHL/SRSHL/URSHL/SQRSHL/UQRSHL)."""
    w = a.size()
    sh = z3.SignExt(w - 8, sh_byte) if w > 8 else sh_byte
    zero = z3.BitVecVal(0, w)
    w_bv = z3.BitVecVal(w, w)
    neg_sh = sh < zero
    # Left shift (sh >= 0): sh in [0, 127]
    sh_ge_w = z3.UGE(sh, w_bv)
    l_plain = z3.If(sh_ge_w, zero, a << sh)
    if saturating:
        if signed:
            smin = z3.BitVecVal(1 << (w - 1), w)
            smax = z3.BitVecVal((1 << (w - 1)) - 1, w)
            sat_val = z3.If(a < zero, smin, smax)
            l_ovf = z3.If(sh_ge_w, a != zero, (l_plain >> sh) != a)
            l_res = z3.If(l_ovf, sat_val, l_plain)
        else:
            umax = z3.BitVecVal((1 << w) - 1, w)
            l_ovf = z3.If(sh_ge_w, a != zero, z3.LShR(l_plain, sh) != a)
            l_res = z3.If(l_ovf, umax, l_plain)
    else:
        l_res = l_plain

    # Right shift (sh < 0): r = -sh in [1, 128] (16-bit so -(-128) = 128 fits without overflow).
    r16 = -z3.SignExt(8, sh_byte)
    w16 = z3.BitVecVal(w, 16)
    r_w = z3.Extract(w - 1, 0, r16) if w <= 16 else z3.ZeroExt(w - 16, r16)
    if not rounding:
        if signed:
            r_res = z3.If(z3.UGE(r16, w16), a >> z3.BitVecVal(w - 1, w), a >> r_w)
        else:
            r_res = z3.If(z3.UGE(r16, w16), zero, z3.LShR(a, r_w))
    else:
        r_lt_w = z3.ULT(r16, w16)
        r_m1 = r_w - z3.BitVecVal(1, w)
        rnd_bit = z3.LShR(a, r_m1) & z3.BitVecVal(1, w)
        if signed:
            r_res = z3.If(r_lt_w, (a >> r_w) + rnd_bit, zero)
        else:
            msb = z3.LShR(a, z3.BitVecVal(w - 1, w))
            r_res = z3.If(
                r_lt_w,
                z3.LShR(a, r_w) + rnd_bit,
                z3.If(r16 == w16, msb, zero),
            )
    return z3.If(neg_sh, r_res, l_res)


def _decode_immh_fp(immh: int, immb: int) -> Optional[Tuple[int, int]]:
    imm7 = (immh << 3) | immb
    if immh & 8:
        return 8, 128 - imm7
    if immh & 4:
        return 4, 64 - imm7
    if immh & 2:
        return 2, 32 - imm7
    return None


def decode_ext_insn(w: int, pc: int) -> Optional[Insn]:
    rd = w & 31
    rn = (w >> 5) & 31
    rm = (w >> 16) & 31

    # 1. ARMv8.3 FJCVTZS Wd, Dn
    if (w & 0xFFFFFC00) == 0x1E7E0000:
        return Insn(op="FJCVTZS", sf=0, rd=rd, rn=rn, size=4, raw=w)

    # 2a. Scalar GPR <-> FP fixed-point #fbits (bit 21 == 0)
    if (w & 0x7F200000) == 0x1E000000:
        sf = (w >> 31) & 1
        ftype = (w >> 22) & 3
        opc6 = (w >> 16) & 0x3F
        scale = (w >> 10) & 0x3F
        base_op = _GPR_FIX_MAP.get(opc6)
        if base_op is not None and ftype in (0, 1, 3):
            fbits = 64 - scale
            if (sf == 1 and 1 <= fbits <= 64) or (sf == 0 and 1 <= fbits <= 32):
                nb = 2 if ftype == 3 else (8 if ftype == 1 else 4)
                op = f"{base_op}_H" if ftype == 3 else base_op
                return Insn(
                    op=op, sf=sf, rd=rd, rn=rn, imm=fbits, size=8 if sf else 4, extra=nb, raw=w
                )

    # 2b. AdvSIMD Vector fixed-point #fbits (0 Q U 011110 immh immb opc 1 Rn Rd)
    if (w & 0x9F800400) == 0x0F000400:
        q = (w >> 30) & 1
        u = (w >> 29) & 1
        immh = (w >> 19) & 0xF
        immb = (w >> 16) & 7
        opc = (w >> 11) & 0x1F
        if opc in (0x1C, 0x1F) and immh != 0:
            dec = _decode_immh_fp(immh, immb)
            if dec is not None:
                nb, fbits = dec
                if not (nb == 8 and q == 0):
                    if opc == 0x1C:
                        op = "VUCVTF_FIX" if u else "VSCVTF_FIX"
                    else:
                        op = "VFCVTZU_FIX" if u else "VFCVTZS_FIX"
                    return Insn(
                        op=op, rd=rd, rn=rn, imm=fbits, size=16 if q else 8, extra=nb, raw=w
                    )

    # 2c & 3d. AdvSIMD Scalar Shift-by-Immediate (0 1 U 111110 immh immb opc 1 Rn Rd)
    if (w & 0xDF800400) == 0x5F000400:
        u = (w >> 29) & 1
        immh = (w >> 19) & 0xF
        immb = (w >> 16) & 7
        opc = (w >> 11) & 0x1F
        if opc in (0x1C, 0x1F) and immh != 0:
            dec = _decode_immh_fp(immh, immb)
            if dec is not None:
                nb, fbits = dec
                if opc == 0x1C:
                    op = "SUCVTF_FIX" if u else "SSCVTF_FIX"
                else:
                    op = "SFCVTZU_FIX" if u else "SFCVTZS_FIX"
                return Insn(op=op, rd=rd, rn=rn, imm=fbits, size=nb, extra=nb, raw=w)
        if immh & 8:
            imm7 = (immh << 3) | immb
            lop = _SSHI_LEFT.get((u, opc))
            if lop is not None:
                return Insn(op=lop, rd=rd, rn=rn, imm=imm7 - 64, size=8, raw=w)
            rop = _SSHI_RIGHT.get((u, opc))
            if rop is not None:
                return Insn(op=rop, rd=rd, rn=rn, imm=128 - imm7, size=8, raw=w)

    # 3a. AdvSIMD Scalar 3-same (0 1 U 11110 size 1 Rm opc 1 Rn Rd)
    if (w & 0xDF200400) == 0x5E200400:
        u = (w >> 29) & 1
        sz = (w >> 22) & 3
        opc = (w >> 11) & 0x1F
        if sz == 3 and (u, opc) in _S3SAME_D_ONLY:
            return Insn(op=_S3SAME_D_ONLY[(u, opc)], rd=rd, rn=rn, rm=rm, extra=8, raw=w)
        if (u, opc) in _S3SAME_ALL_SZ:
            return Insn(op=_S3SAME_ALL_SZ[(u, opc)], rd=rd, rn=rn, rm=rm, extra=1 << sz, raw=w)
        if opc == 0x16 and sz in (1, 2):
            op = "S_SQRDMULH" if u else "S_SQDMULH"
            return Insn(op=op, rd=rd, rn=rn, rm=rm, extra=1 << sz, raw=w)

    # 3c. AdvSIMD Scalar Pairwise (check before 3b: bits[21:17] == 11000 vs 10000)
    if (w & 0xFFFFFC00) == 0x5EF1B800:
        return Insn(op="S_ADDP", rd=rd, rn=rn, extra=8, raw=w)
    if (w & 0xDF3F0C00) == 0x5E300800:
        u = (w >> 29) & 1
        o = (w >> 23) & 1
        sz = (w >> 22) & 1
        opc4 = (w >> 12) & 0xF
        if u == 0 and sz != 0:
            return None
        nb = 2 if u == 0 else (8 if sz else 4)
        if opc4 == 0xD and o == 0:
            return Insn(op="S_FADDP", rd=rd, rn=rn, extra=nb, raw=w)
        if opc4 == 0xF:
            return Insn(op="S_FMINP" if o else "S_FMAXP", rd=rd, rn=rn, extra=nb, raw=w)
        if opc4 == 0xC:
            return Insn(op="S_FMINNMP" if o else "S_FMAXNMP", rd=rd, rn=rn, extra=nb, raw=w)

    # 3b. AdvSIMD Scalar 2-reg misc (0 1 U 11110 size 10000 opc 10 Rn Rd)
    if (w & 0xDF3E0C00) == 0x5E200800:
        u = (w >> 29) & 1
        sz = (w >> 22) & 3
        opc = (w >> 12) & 0x1F
        if opc == 0x0B and sz == 3:
            return Insn(op="S_NEG" if u else "S_ABS", rd=rd, rn=rn, extra=8, raw=w)
        if opc == 0x07:
            return Insn(op="S_SQNEG" if u else "S_SQABS", rd=rd, rn=rn, extra=1 << sz, raw=w)
        if opc == 0x14 and sz in (0, 1, 2):
            return Insn(op="S_UQXTN" if u else "S_SQXTN", rd=rd, rn=rn, extra=1 << sz, raw=w)
        if opc == 0x12 and u == 1 and sz in (0, 1, 2):
            return Insn(op="S_SQXTUN", rd=rd, rn=rn, extra=1 << sz, raw=w)

    return None


def step_ext_insn(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    op = insn.op
    if op not in NEON_SCALAR_OPS:
        return None
    st.pc += 4

    # 1. ARMv8.3 FJCVTZS Wd, Dn
    if op == "FJCVTZS":
        dn = st.read_vreg(insn.rn, 64)
        res32, z_flag = _eval_fjcvtzs(dn)
        st.write_reg(insn.rd, res32, sf=0)
        st.n = z3.BoolVal(False)
        st.z = z_flag
        st.c = z3.BoolVal(False)
        st.v = z3.BoolVal(False)
        return [("next", st)]

    # 2a. Scalar GPR <-> FP fixed-point #fbits
    if op in (
        "SCVTF_FIX", "UCVTF_FIX", "SCVTF_FIX_H", "UCVTF_FIX_H",
        "FCVTZS_FIX", "FCVTZU_FIX", "FCVTZS_FIX_H", "FCVTZU_FIX_H",
    ):
        nb = insn.extra
        fbits = insn.imm
        signed = op.startswith("SCVT") or op.startswith("FCVTZS")
        if op.startswith(("SCVT", "UCVT")):
            iv = st.read_reg(insn.rn, sf=insn.sf)
            st.write_vreg(insn.rd, _int_to_fp_fixed(iv, fbits, nb, signed))
        else:
            fp_b = st.read_vreg(insn.rn, nb * 8)
            res = _fp_to_int_fixed(fp_b, fbits, nb, insn.size * 8, signed)
            st.write_reg(insn.rd, res, sf=insn.sf)
        return [("next", st)]

    # 2b & 2c. AdvSIMD Vector & Scalar fixed-point #fbits
    if op in (
        "VSCVTF_FIX", "VUCVTF_FIX", "VFCVTZS_FIX", "VFCVTZU_FIX",
        "SSCVTF_FIX", "SUCVTF_FIX", "SFCVTZS_FIX", "SFCVTZU_FIX",
    ):
        nb = insn.extra
        bw = nb * 8
        fbits = insn.imm
        to_fp = "CVTF" in op
        signed = "SCVT" in op or "TZS" in op
        if op.startswith("S"):
            lane = st.read_vreg(insn.rn, bw)
            out = (
                _int_to_fp_fixed(lane, fbits, nb, signed)
                if to_fp
                else _fp_to_int_fixed(lane, fbits, nb, bw, signed)
            )
            st.write_vreg(insn.rd, out)
        else:
            src = st.read_vreg(insn.rn, insn.size * 8)
            n_lanes = insn.size // nb
            lanes: List[z3.BitVecRef] = []
            for i in range(n_lanes):
                lo = i * bw
                lane = z3.Extract(lo + bw - 1, lo, src)
                lanes.append(
                    _int_to_fp_fixed(lane, fbits, nb, signed)
                    if to_fp
                    else _fp_to_int_fixed(lane, fbits, nb, bw, signed)
                )
            res = z3.Concat(*reversed(lanes)) if n_lanes > 1 else lanes[0]
            st.write_vreg(insn.rd, res)
        return [("next", st)]

    # 3a. AdvSIMD Scalar 3-same
    if op in (
        "S_ADD", "S_SUB", "S_SQADD", "S_UQADD", "S_SQSUB", "S_UQSUB",
        "S_SQDMULH", "S_SQRDMULH",
        "S_CMEQ", "S_CMGE", "S_CMGT", "S_CMHI", "S_CMHS", "S_CMTST",
        "S_SSHL", "S_USHL", "S_SQSHL", "S_UQSHL",
        "S_SRSHL", "S_URSHL", "S_SQRSHL", "S_UQRSHL",
    ):
        bw = insn.extra * 8
        a = st.read_vreg(insn.rn, bw)
        b = st.read_vreg(insn.rm, bw)
        ones = z3.BitVecVal((1 << bw) - 1, bw)
        zeros = z3.BitVecVal(0, bw)
        if op == "S_ADD":
            out = a + b
        elif op == "S_SUB":
            out = a - b
        elif op == "S_SQADD":
            out = _sat_signed(z3.SignExt(1, a) + z3.SignExt(1, b), bw)
        elif op == "S_UQADD":
            out = _sat_unsigned(z3.ZeroExt(1, a) + z3.ZeroExt(1, b), bw)
        elif op == "S_SQSUB":
            out = _sat_signed(z3.SignExt(1, a) - z3.SignExt(1, b), bw)
        elif op == "S_UQSUB":
            out = z3.If(z3.ULT(a, b), zeros, a - b)
        elif op in ("S_SQDMULH", "S_SQRDMULH"):
            prod = z3.SignExt(bw, a) * z3.SignExt(bw, b)
            rnd_c = z3.BitVecVal(1 << (bw - 1) if op == "S_SQRDMULH" else 0, 2 * bw)
            dbl = (prod << z3.BitVecVal(1, 2 * bw)) + rnd_c
            smin = z3.BitVecVal(1 << (bw - 1), bw)
            smax = z3.BitVecVal((1 << (bw - 1)) - 1, bw)
            out = z3.If(z3.And(a == smin, b == smin), smax, z3.Extract(2 * bw - 1, bw, dbl))
        elif op == "S_CMEQ":
            out = z3.If(a == b, ones, zeros)
        elif op == "S_CMGE":
            out = z3.If(a >= b, ones, zeros)
        elif op == "S_CMGT":
            out = z3.If(a > b, ones, zeros)
        elif op == "S_CMHI":
            out = z3.If(z3.UGT(a, b), ones, zeros)
        elif op == "S_CMHS":
            out = z3.If(z3.UGE(a, b), ones, zeros)
        elif op == "S_CMTST":
            out = z3.If((a & b) != zeros, ones, zeros)
        else:
            sh_b = z3.Extract(7, 0, b)
            signed = op in ("S_SSHL", "S_SQSHL", "S_SRSHL", "S_SQRSHL")
            rounding = op in ("S_SRSHL", "S_URSHL", "S_SQRSHL", "S_UQRSHL")
            sat = op in ("S_SQSHL", "S_UQSHL", "S_SQRSHL", "S_UQRSHL")
            out = _eval_var_shift(a, sh_b, signed, rounding, sat)
        st.write_vreg(insn.rd, out)
        return [("next", st)]

    # 3b. AdvSIMD Scalar 2-reg misc
    if op in ("S_ABS", "S_NEG", "S_SQABS", "S_SQNEG", "S_SQXTN", "S_UQXTN", "S_SQXTUN"):
        bw = insn.extra * 8
        if op in ("S_SQXTN", "S_UQXTN", "S_SQXTUN"):
            src = st.read_vreg(insn.rn, 2 * bw)
            if op == "S_SQXTN":
                out = _sat_signed(src, bw)
            elif op == "S_UQXTN":
                out = _sat_unsigned(src, bw, signed_in=False)
            else:
                out = _sat_unsigned(src, bw, signed_in=True)
        else:
            a = st.read_vreg(insn.rn, bw)
            zero = z3.BitVecVal(0, bw)
            smin = z3.BitVecVal(1 << (bw - 1), bw)
            smax = z3.BitVecVal((1 << (bw - 1)) - 1, bw)
            if op == "S_ABS":
                out = z3.If(a < zero, -a, a)
            elif op == "S_NEG":
                out = -a
            elif op == "S_SQABS":
                out = z3.If(a == smin, smax, z3.If(a < zero, -a, a))
            else:
                out = z3.If(a == smin, smax, -a)
        st.write_vreg(insn.rd, out)
        return [("next", st)]

    # 3c. AdvSIMD Scalar Pairwise
    if op == "S_ADDP":
        v = st.read_vreg(insn.rn, 128)
        st.write_vreg(insn.rd, z3.Extract(63, 0, v) + z3.Extract(127, 64, v))
        return [("next", st)]
    if op in ("S_FADDP", "S_FMAXP", "S_FMINP", "S_FMAXNMP", "S_FMINNMP"):
        nb = insn.extra
        bw = nb * 8
        v = st.read_vreg(insn.rn, 2 * bw)
        a0 = z3.Extract(bw - 1, 0, v)
        a1 = z3.Extract(2 * bw - 1, bw, v)
        if op == "S_FADDP":
            s = _fp_sort(nb)
            out = _canon_fp_bits(z3.fpAdd(z3.RNE(), z3.fpBVToFP(a0, s), z3.fpBVToFP(a1, s)), nb)
        else:
            out = _fp_minmax_pair(
                a0, a1, nb,
                is_max=op in ("S_FMAXP", "S_FMAXNMP"),
                is_nm=op in ("S_FMAXNMP", "S_FMINNMP"),
            )
        st.write_vreg(insn.rd, out)
        return [("next", st)]

    # 3d. AdvSIMD Scalar Shift-by-Immediate (64-bit D register)
    sh = insn.imm
    a = st.read_vreg(insn.rn, 64)
    d = st.read_vreg(insn.rd, 64)
    if op == "S_SHL":
        out = a << bv64(sh)
    elif op == "S_SLI":
        mask = bv64((1 << sh) - 1) if sh > 0 else bv64(0)
        out = (d & mask) | (a << bv64(sh))
    elif op == "S_SRI":
        if sh == 64:
            out = d
        else:
            hi_mask = bv64(((1 << 64) - 1) ^ ((1 << (64 - sh)) - 1))
            out = (d & hi_mask) | z3.LShR(a, bv64(sh))
    else:
        signed = op in ("S_SSHR", "S_SRSHR", "S_SSRA", "S_SRSRA")
        rounding = op in ("S_SRSHR", "S_URSHR", "S_SRSRA", "S_URSRA")
        accum = op in ("S_SSRA", "S_USRA", "S_SRSRA", "S_URSRA")
        if sh == 64:
            if not rounding:
                shifted = (a >> bv64(63)) if signed else bv64(0)
            else:
                shifted = bv64(0) if signed else z3.LShR(a, bv64(63))
        else:
            base = (a >> bv64(sh)) if signed else z3.LShR(a, bv64(sh))
            if rounding:
                rnd = z3.LShR(a, bv64(sh - 1)) & bv64(1)
                shifted = base + rnd
            else:
                shifted = base
        out = (d + shifted) if accum else shifted
    st.write_vreg(insn.rd, out)
    return [("next", st)]
