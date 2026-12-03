"""Bit-level decoder for 32-bit AArch64 (ARMv8-A) machine instruction words."""

from __future__ import annotations

import dataclasses
from typing import Optional, Tuple


@dataclasses.dataclass(frozen=True)
class Insn:
    op: str
    sf: int = 1
    rd: int = 31
    rn: int = 31
    rm: int = 31
    ra: int = 31
    rt: int = 31
    rt2: int = 31
    imm: int = 0
    shift_type: int = 0
    shift_amt: int = 0
    cond: int = 0
    set_flags: bool = False
    mode: str = ""
    size: int = 8
    signed: bool = False
    extra: int = 0
    raw: int = 0


def sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def ror_int(val: int, shift: int, width: int) -> int:
    mask = (1 << width) - 1
    shift %= width
    val &= mask
    return ((val >> shift) | ((val << (width - shift)) & mask)) & mask


def decode_bitmasks(imm_n: int, imms: int, immr: int, sf: int) -> Tuple[int, int]:
    """Exact ARMv8 DecodeBitMasks returning (wmask, tmask) for 32/64-bit ops."""
    reg_size = 64 if sf else 32
    combined = (imm_n << 6) | ((~imms) & 0x3F)
    length = combined.bit_length() - 1
    if length < 1:
        raise ValueError(f"invalid bitmask encoding N={imm_n} imms={imms} immr={immr}")
    esize = 1 << length
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    diff = (s - r) & levels
    welem = (1 << (s + 1)) - 1
    telem = (1 << (diff + 1)) - 1
    wpat = ror_int(welem, r, esize)
    wmask = 0
    tmask = 0
    for off in range(0, reg_size, esize):
        wmask |= wpat << off
        tmask |= telem << off
    full_mask = (1 << reg_size) - 1
    return wmask & full_mask, tmask & full_mask


def _ctz5(imm5: int) -> Tuple[int, int]:
    """Decode ARMv8 SIMD imm5 into (esize_shift 0..3, lane_index)."""
    if imm5 == 0:
        raise ValueError("invalid SIMD imm5=0")
    shift = (imm5 & -imm5).bit_length() - 1
    if shift > 3:
        raise ValueError(f"invalid SIMD imm5=0x{imm5:x}")
    return shift, imm5 >> (shift + 1)


def _advsimd_expand_imm(op: int, cmode: int, imm8: int) -> int:
    """Exact ARMv8 AdvSIMDExpandImm returning the 64-bit repeated pattern."""
    if (cmode & 0x9) == 0x0:
        sh = (cmode >> 1) * 8
        w32 = (imm8 << sh) & 0xFFFFFFFF
        return w32 | (w32 << 32)
    if (cmode & 0xD) == 0x8:
        sh = ((cmode >> 1) & 1) * 8
        h16 = (imm8 << sh) & 0xFFFF
        return h16 | (h16 << 16) | (h16 << 32) | (h16 << 48)
    if (cmode & 0xE) == 0xC:
        w32 = ((imm8 << 8) | 0xFF) if (cmode & 1) == 0 else ((imm8 << 16) | 0xFFFF)
        return w32 | (w32 << 32)
    if cmode == 0xE and op == 0:
        return sum(imm8 << (i * 8) for i in range(8))
    if cmode == 0xE and op == 1:
        return sum((0xFF if ((imm8 >> i) & 1) else 0) << (i * 8) for i in range(8))
    raise ValueError(f"unsupported AdvSIMDExpandImm op={op} cmode={cmode}")


def decode_core_aarch64(w: int, pc: int) -> Optional[Insn]:
    """Decode one 32-bit core AArch64 instruction word, or return None for ISA extensions."""
    if w == 0xD503201F:
        return Insn(op="NOP", raw=w)
    if (w & 0xFFE0001F) == 0xD4200000:
        return Insn(op="BRK", imm=(w >> 5) & 0xFFFF, raw=w)
    if (w & 0xFFE0001F) == 0xD4000001:
        return Insn(op="SVC", imm=(w >> 5) & 0xFFFF, raw=w)

    # Branch register: RET / BR / BLR
    if (w & 0xFFFFFC1F) == 0xD65F0000:
        return Insn(op="RET", rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return Insn(op="BR", rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return Insn(op="BLR", rn=(w >> 5) & 0x1F, raw=w)

    # Unconditional branch immediate: B / BL
    if ((w >> 26) & 0x1F) == 0x05:
        op = "BL" if (w >> 31) & 1 else "B"
        off = sext(w & 0x3FFFFFF, 26) << 2
        return Insn(op=op, imm=pc + off, raw=w)

    # Conditional branch: B.cond
    if (w & 0xFF000010) == 0x54000000:
        off = sext((w >> 5) & 0x7FFFF, 19) << 2
        return Insn(op="B_COND", cond=w & 0xF, imm=pc + off, raw=w)

    # CBZ / CBNZ
    if (w & 0x7E000000) == 0x34000000:
        op = "CBNZ" if (w >> 24) & 1 else "CBZ"
        off = sext((w >> 5) & 0x7FFFF, 19) << 2
        return Insn(op=op, sf=(w >> 31) & 1, rt=w & 0x1F, imm=pc + off, raw=w)

    # TBZ / TBNZ
    if (w & 0x7E000000) == 0x36000000:
        op = "TBNZ" if (w >> 24) & 1 else "TBZ"
        bit = (((w >> 31) & 1) << 5) | ((w >> 19) & 0x1F)
        off = sext((w >> 5) & 0x3FFF, 14) << 2
        return Insn(op=op, rt=w & 0x1F, imm=pc + off, extra=bit, raw=w)

    # PC-relative: ADR / ADRP
    if (w & 0x1F000000) == 0x10000000:
        op = "ADRP" if (w >> 31) & 1 else "ADR"
        imm21 = sext((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
        return Insn(op=op, rd=w & 0x1F, imm=imm21, raw=w)

    # Load Register (literal) / PRFM literal (GPR, V=0)
    if (w & 0x3F000000) == 0x18000000:
        opc = (w >> 30) & 3
        off = sext((w >> 5) & 0x7FFFF, 19) << 2
        if opc == 3:
            return Insn(op="PRFM_LIT", rt=w & 0x1F, imm=pc + off, raw=w)
        return Insn(
            op="LDR_LIT",
            sf=1 if opc in (1, 2) else 0,
            rt=w & 0x1F,
            imm=pc + off,
            size=8 if opc == 1 else 4,
            signed=(opc == 2),
            raw=w,
        )

    # Load Register (literal) SIMD/FP (V=1): LDR St / Dt / Qt
    if (w & 0x3F000000) == 0x1C000000:
        opc = (w >> 30) & 3
        if opc > 2:
            raise ValueError(f"unsupported SIMD LDR literal opc={opc} word=0x{w:08x}")
        off = sext((w >> 5) & 0x7FFFF, 19) << 2
        return Insn(op="VLDR_LIT", rt=w & 0x1F, imm=pc + off, size=(4 << opc), raw=w)

    # Add/Sub immediate
    if (w & 0x1F800000) == 0x11000000:
        sf = (w >> 31) & 1
        sub = (w >> 30) & 1
        sflag = bool((w >> 29) & 1)
        sh = (w >> 22) & 1
        imm12 = ((w >> 10) & 0xFFF) << (12 if sh else 0)
        op = "SUB_IMM" if sub else "ADD_IMM"
        return Insn(
            op=op, sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            imm=imm12, set_flags=sflag, raw=w,
        )

    # Move wide: MOVN / MOVZ / MOVK
    if (w & 0x1F800000) == 0x12800000:
        opc = (w >> 29) & 3
        names = {0: "MOVN", 2: "MOVZ", 3: "MOVK"}
        if opc not in names:
            raise ValueError(f"unsupported mov wide opc={opc} word=0x{w:08x}")
        return Insn(
            op=names[opc], sf=(w >> 31) & 1, rd=w & 0x1F,
            imm=(w >> 5) & 0xFFFF, shift_amt=((w >> 21) & 3) * 16, raw=w,
        )

    # Logical immediate
    if (w & 0x1F800000) == 0x12000000:
        sf = (w >> 31) & 1
        opc = (w >> 29) & 3
        imm_n = (w >> 22) & 1
        immr = (w >> 16) & 0x3F
        imms = (w >> 10) & 0x3F
        wmask, _ = decode_bitmasks(imm_n, imms, immr, sf)
        names = {0: "AND_IMM", 1: "ORR_IMM", 2: "EOR_IMM", 3: "AND_IMM"}
        return Insn(
            op=names[opc], sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            imm=wmask, set_flags=(opc == 3), raw=w,
        )

    # Bitfield: SBFM / BFM / UBFM
    if (w & 0x1F800000) == 0x13000000:
        sf = (w >> 31) & 1
        opc = (w >> 29) & 3
        names = {0: "SBFM", 1: "BFM", 2: "UBFM"}
        if opc not in names:
            raise ValueError(f"unsupported bitfield opc={opc} word=0x{w:08x}")
        return Insn(
            op=names[opc], sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            imm=(w >> 10) & 0x3F, shift_amt=(w >> 16) & 0x3F,
            extra=(w >> 22) & 1, raw=w,
        )

    # Extract: EXTR (includes ROR imm)
    if (w & 0x1F800000) == 0x13800000:
        return Insn(
            op="EXTR", sf=(w >> 31) & 1, rd=w & 0x1F,
            rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            shift_amt=(w >> 10) & 0x3F, raw=w,
        )

    # Logical shifted register
    if (w & 0x1F000000) == 0x0A000000:
        sf = (w >> 31) & 1
        opc = (w >> 29) & 3
        neg = (w >> 21) & 1
        tbl = {
            (0, 0): ("AND_REG", False), (0, 1): ("BIC_REG", False),
            (1, 0): ("ORR_REG", False), (1, 1): ("ORN_REG", False),
            (2, 0): ("EOR_REG", False), (2, 1): ("EON_REG", False),
            (3, 0): ("AND_REG", True),  (3, 1): ("BIC_REG", True),
        }
        op, sflag = tbl[(opc, neg)]
        return Insn(
            op=op, sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            shift_type=(w >> 22) & 3, shift_amt=(w >> 10) & 0x3F,
            set_flags=sflag, raw=w,
        )

    # Add/Sub shifted register
    if (w & 0x1F200000) == 0x0B000000:
        op = "SUB_REG" if (w >> 30) & 1 else "ADD_REG"
        return Insn(
            op=op, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, shift_type=(w >> 22) & 3,
            shift_amt=(w >> 10) & 0x3F, set_flags=bool((w >> 29) & 1), raw=w,
        )

    # Add/Sub extended register
    if (w & 0x1FE00000) == 0x0B200000:
        op = "SUB_EXT" if (w >> 30) & 1 else "ADD_EXT"
        return Insn(
            op=op, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, extra=(w >> 13) & 7,
            shift_amt=(w >> 10) & 7, set_flags=bool((w >> 29) & 1), raw=w,
        )

    # ADC / ADCS / SBC / SBCS
    if (w & 0x1FE0FC00) == 0x1A000000:
        op = "SBC" if (w >> 30) & 1 else "ADC"
        return Insn(
            op=op, sf=(w >> 31) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, set_flags=bool((w >> 29) & 1), raw=w,
        )

    # Conditional compare (register / immediate): CCMP / CCMN
    if (w & 0x3FE00C10) == 0x3A400000:
        op = "CCMP_REG" if (w >> 30) & 1 else "CCMN_REG"
        return Insn(
            op=op, sf=(w >> 31) & 1, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            cond=(w >> 12) & 0xF, extra=w & 0xF, set_flags=True, raw=w,
        )
    if (w & 0x3FE00C10) == 0x3A400800:
        op = "CCMP_IMM" if (w >> 30) & 1 else "CCMN_IMM"
        return Insn(
            op=op, sf=(w >> 31) & 1, rn=(w >> 5) & 0x1F, imm=(w >> 16) & 0x1F,
            cond=(w >> 12) & 0xF, extra=w & 0xF, set_flags=True, raw=w,
        )

    # Conditional select: CSEL / CSINC / CSINV / CSNEG
    if (w & 0x1FE00800) == 0x1A800000:
        op_bit = (w >> 30) & 1
        op2 = (w >> 10) & 3
        names = {(0, 0): "CSEL", (0, 1): "CSINC", (1, 0): "CSINV", (1, 1): "CSNEG"}
        if (op_bit, op2) not in names:
            raise ValueError(f"unsupported csel op word=0x{w:08x}")
        return Insn(
            op=names[(op_bit, op2)], sf=(w >> 31) & 1, rd=w & 0x1F,
            rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, cond=(w >> 12) & 0xF, raw=w,
        )

    # Data-processing 1-source: RBIT / REV16 / REV32 / REV / CLZ / CLS
    if (w & 0x5FE0FC00) in (
        0x5AC00000, 0x5AC00400, 0x5AC00800, 0x5AC00C00, 0x5AC01000, 0x5AC01400,
    ):
        sf = (w >> 31) & 1
        code = (w >> 10) & 0x3F
        if code == 3 and sf == 0:
            raise ValueError(f"unallocated 32-bit REV code=3 word=0x{w:08x}")
        names = {
            0: "RBIT", 1: "REV16", 2: ("REV32" if sf else "REV"), 3: "REV", 4: "CLZ", 5: "CLS",
        }
        return Insn(op=names[code], sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F, raw=w)

    # Data-processing 2-source: UDIV / SDIV / LSLV / LSRV / ASRV / RORV
    if (w & 0x5FE00000) == 0x1AC00000:
        code = (w >> 10) & 0x3F
        names = {2: "UDIV", 3: "SDIV", 8: "LSLV", 9: "LSRV", 10: "ASRV", 11: "RORV"}
        if code in names:
            return Insn(
                op=names[code], sf=(w >> 31) & 1, rd=w & 0x1F,
                rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w,
            )

    # Data-processing 3-source: MADD / MSUB / SMADDL / SMSUBL / UMADDL / UMSUBL / UMULH / SMULH
    if (w & 0x1F000000) == 0x1B000000:
        sf = (w >> 31) & 1
        op31 = (w >> 21) & 7
        o0 = (w >> 15) & 1
        if op31 == 0:
            op = "MSUB" if o0 else "MADD"
        elif op31 == 1 and sf == 1:
            op = "SMSUBL" if o0 else "SMADDL"
        elif op31 == 5 and sf == 1:
            op = "UMSUBL" if o0 else "UMADDL"
        elif op31 == 6 and o0 == 0 and sf == 1:
            op = "UMULH"
        elif op31 == 2 and o0 == 0 and sf == 1:
            op = "SMULH"
        else:
            raise ValueError(f"unsupported dp3 op31={op31} o0={o0} word=0x{w:08x}")
        return Insn(
            op=op, sf=sf, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, ra=(w >> 10) & 0x1F, raw=w,
        )

    # Load/Store Pair (GPR & SIMD, including LDNP/STNP)
    if (w & 0x3A000000) == 0x28000000:
        is_simd = bool((w >> 26) & 1)
        opc = (w >> 30) & 3
        mode_bits = (w >> 23) & 3
        is_load = bool((w >> 22) & 1)
        modes = {0: "off", 1: "post", 2: "off", 3: "pre"}
        if is_simd:
            if opc > 2:
                raise ValueError(f"unsupported SIMD ldp/stp opc={opc} word=0x{w:08x}")
            scale = 2 + opc
            imm = sext((w >> 15) & 0x7F, 7) << scale
            return Insn(
                op="VLDP" if is_load else "VSTP",
                rt=w & 0x1F, rt2=(w >> 10) & 0x1F, rn=(w >> 5) & 0x1F,
                imm=imm, mode=modes[mode_bits], size=(1 << scale), raw=w,
            )
        scale = 3 if opc == 2 else 2
        imm = sext((w >> 15) & 0x7F, 7) << scale
        return Insn(
            op="LDP" if is_load else "STP",
            sf=1 if opc == 2 else 0,
            rt=w & 0x1F, rt2=(w >> 10) & 0x1F, rn=(w >> 5) & 0x1F,
            imm=imm, mode=modes[mode_bits], size=(1 << scale),
            signed=(opc == 1), raw=w,
        )

    # Load/Store Register GPR (V=0: unsigned offset, pre/post/unscaled, reg offset)
    if (w & 0x3F000000) == 0x39000000:
        return _decode_ldst_single(w, "uoff")
    if (w & 0x3F200000) == 0x38000000:
        m = (w >> 10) & 3
        modes = {0: "unscaled", 1: "post", 3: "pre"}
        if m not in modes:
            raise ValueError(f"unsupported ldst imm9 mode={m} word=0x{w:08x}")
        return _decode_ldst_single(w, modes[m])
    if (w & 0x3F200C00) == 0x38200800:
        return _decode_ldst_single(w, "reg")

    # Load/Store Register SIMD/FP (V=1: B/H/S/D/Q)
    if (w & 0x3F000000) == 0x3D000000:
        return _decode_simd_ldst(w, "uoff")
    if (w & 0x3F200000) == 0x3C000000:
        m = (w >> 10) & 3
        modes = {0: "unscaled", 1: "post", 3: "pre"}
        if m not in modes:
            raise ValueError(f"unsupported simd ldst imm9 mode={m} word=0x{w:08x}")
        return _decode_simd_ldst(w, modes[m])
    if (w & 0x3F200C00) == 0x3C200800:
        return _decode_simd_ldst(w, "reg")

    # NEON/SIMD three-same bitwise: AND/BIC/ORR(MOV)/ORN/EOR/BSL/BIT/BIF
    if (w & 0x9F20FC00) == 0x0E201C00:
        u_bit = (w >> 29) & 1
        sz = (w >> 22) & 3
        tbl = {
            (0, 0): "VAND", (0, 1): "VBIC", (0, 2): "VORR", (0, 3): "VORN",
            (1, 0): "VEOR", (1, 1): "VBSL", (1, 2): "VBIT", (1, 3): "VBIF",
        }
        return Insn(
            op=tbl[(u_bit, sz)], sf=(w >> 30) & 1, rd=w & 0x1F,
            rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w,
        )

    # NEON/SIMD NOT (MVN) and REV64 / REV32 / REV16
    if (w & 0xBFFFFC00) == 0x2E205800:
        return Insn(op="VNOT", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xBF3FFC00) == 0x0E200800:
        return Insn(
            op="VREV64", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            size=1 << ((w >> 22) & 3), raw=w,
        )
    if (w & 0xBF3FFC00) == 0x2E200800:
        return Insn(
            op="VREV32", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            size=1 << ((w >> 22) & 3), raw=w,
        )
    if (w & 0xBF3FFC00) == 0x0E201800:
        return Insn(op="VREV16", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1, raw=w)

    # NEON/SIMD integer vector ADD / SUB (.8B/.16B/.4H/.8H/.2S/.4S/.2D)
    if (w & 0x9F20FC00) == 0x0E208400:
        q = (w >> 30) & 1
        sz = (w >> 22) & 3
        if q == 0 and sz == 3:
            raise ValueError(f"invalid 64-bit vector ADD/SUB size=3 word=0x{w:08x}")
        op = "VSUB" if ((w >> 29) & 1) else "VADD"
        return Insn(
            op=op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            size=1 << sz, raw=w,
        )

    # ARMv8.2 SHA3 (Keccak): EOR3, BCAX, RAX1, XAR
    if (w & 0xFFE08000) == 0xCE000000:
        return Insn(
            op="EOR3", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            ra=(w >> 10) & 0x1F, raw=w,
        )
    if (w & 0xFFE08000) == 0xCE200000:
        return Insn(
            op="BCAX", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            ra=(w >> 10) & 0x1F, raw=w,
        )
    if (w & 0xFFE0FC00) == 0xCE608C00:
        return Insn(op="RAX1", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)
    if (w & 0xFFE00000) == 0xCE800000:
        return Insn(
            op="XAR", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            imm=(w >> 10) & 0x3F, raw=w,
        )

    # ARMv8 SHA-256: SHA256H, SHA256H2, SHA256SU0, SHA256SU1
    if (w & 0xFFE0FC00) == 0x5E004000:
        return Insn(op="SHA256H", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)
    if (w & 0xFFE0FC00) == 0x5E005000:
        return Insn(op="SHA256H2", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)
    if (w & 0xFFFFFC00) == 0x5E282800:
        return Insn(op="SHA256SU0", rd=w & 0x1F, rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFE0FC00) == 0x5E006000:
        return Insn(op="SHA256SU1", rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w)

    # NEON/SIMD EXT (extract byte-shifted pair)
    if (w & 0xBFE08400) == 0x2E000000:
        q = (w >> 30) & 1
        imm4 = (w >> 11) & 0xF
        if q == 0 and imm4 >= 8:
            raise ValueError(f"invalid 8B EXT imm4={imm4} word=0x{w:08x}")
        return Insn(
            op="VEXT", sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            imm=imm4, raw=w,
        )

    # NEON/SIMD TBL / TBX (table byte lookup across 1..4 registers)
    if (w & 0xBFE08C00) == 0x0E000000:
        is_tbx = bool((w >> 12) & 1)
        return Insn(
            op="VTBX" if is_tbx else "VTBL", sf=(w >> 30) & 1, rd=w & 0x1F,
            rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, extra=((w >> 13) & 3) + 1, raw=w,
        )

    # GPR <-> SIMD moves: FMOV, INS (general), UMOV, DUP (general), MOVI/MVNI
    fmov_map = {
        0x9E670000: ("FMOV_G2V", 8, 0),
        0x9E660000: ("FMOV_V2G", 8, 0),
        0x1E270000: ("FMOV_G2V", 4, 0),
        0x1E260000: ("FMOV_V2G", 4, 0),
        0x9EAF0000: ("FMOV_G2V", 8, 1),
        0x9EAE0000: ("FMOV_V2G", 8, 1),
    }
    fmov_hit = fmov_map.get(w & 0xFFFFFC00)
    if fmov_hit is not None:
        fop, fsz, lane = fmov_hit
        return Insn(op=fop, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=fsz, extra=lane, raw=w)
    if (w & 0xFFE0FC00) == 0x4E001C00:
        shift, idx = _ctz5((w >> 16) & 0x1F)
        return Insn(op="VINS_G", rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << shift, extra=idx, raw=w)
    if (w & 0xBFE0FC00) == 0x0E003C00:
        shift, idx = _ctz5((w >> 16) & 0x1F)
        return Insn(
            op="VUMOV", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            size=1 << shift, extra=idx, raw=w,
        )
    if (w & 0xBFE0FC00) == 0x0E000C00:
        shift, _ = _ctz5((w >> 16) & 0x1F)
        return Insn(
            op="VDUP_G", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << shift, raw=w,
        )
    if (w & 0x9FF80C00) == 0x0F000400:
        op_bit = (w >> 29) & 1
        cmode = (w >> 12) & 0xF
        if cmode != 15 and not (cmode < 12 and (cmode & 1) == 1):
            imm8 = (((w >> 16) & 7) << 5) | ((w >> 5) & 0x1F)
            is_mvni = op_bit == 1 and cmode != 0xE
            pat64 = _advsimd_expand_imm(op_bit, cmode, imm8)
            if is_mvni:
                pat64 = (~pat64) & 0xFFFFFFFFFFFFFFFF
            return Insn(op="VMOVI", sf=(w >> 30) & 1, rd=w & 0x1F, imm=pat64, raw=w)

    return None


def decode_aarch64(w: int, pc: int) -> Insn:
    """Decode one 32-bit AArch64 instruction word (core + extensions). Fails closed on unknown."""
    insn = decode_core_aarch64(w, pc)
    if insn is not None:
        return insn
    from isa_ext import decode_ext

    ext = decode_ext(w, pc)
    if ext is not None:
        return ext
    raise ValueError(f"unmodeled AArch64 machine word 0x{w:08x} at pc=0x{pc:x}")


def _decode_ldst_single(w: int, mode: str) -> Insn:
    size_code = (w >> 30) & 3
    opc = (w >> 22) & 3
    nbytes = 1 << size_code
    is_load = opc != 0
    signed = opc in (2, 3)
    sf = 1 if (size_code == 3 or opc == 2) else 0
    if mode == "uoff":
        imm = ((w >> 10) & 0xFFF) << size_code
        return Insn(
            op="LDR" if is_load else "STR", sf=sf, rt=w & 0x1F,
            rn=(w >> 5) & 0x1F, imm=imm, mode=mode, size=nbytes,
            signed=signed, raw=w,
        )
    if mode in ("unscaled", "pre", "post"):
        imm = sext((w >> 12) & 0x1FF, 9)
        return Insn(
            op="LDR" if is_load else "STR", sf=sf, rt=w & 0x1F,
            rn=(w >> 5) & 0x1F, imm=imm, mode=mode, size=nbytes,
            signed=signed, raw=w,
        )
    # register offset
    return Insn(
        op="LDR" if is_load else "STR", sf=sf, rt=w & 0x1F,
        rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
        extra=(w >> 13) & 7,
        shift_amt=(size_code if ((w >> 12) & 1) else 0),
        mode="reg", size=nbytes, signed=signed, raw=w,
    )


def _decode_simd_ldst(w: int, mode: str) -> Insn:
    size_code = (w >> 30) & 3
    opc = (w >> 22) & 3
    if opc in (2, 3):
        if size_code != 0:
            raise ValueError(f"invalid SIMD ldst size={size_code} opc={opc} word=0x{w:08x}")
        scale = 4
    else:
        scale = size_code
    nbytes = 1 << scale
    is_load = bool(opc & 1)
    op = "VLDR" if is_load else "VSTR"
    if mode == "uoff":
        imm = ((w >> 10) & 0xFFF) << scale
        return Insn(op=op, rt=w & 0x1F, rn=(w >> 5) & 0x1F, imm=imm, mode=mode, size=nbytes, raw=w)
    if mode in ("unscaled", "pre", "post"):
        imm = sext((w >> 12) & 0x1FF, 9)
        return Insn(op=op, rt=w & 0x1F, rn=(w >> 5) & 0x1F, imm=imm, mode=mode, size=nbytes, raw=w)
    return Insn(
        op=op, rt=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
        extra=(w >> 13) & 7, shift_amt=(scale if ((w >> 12) & 1) else 0),
        mode="reg", size=nbytes, raw=w,
    )
