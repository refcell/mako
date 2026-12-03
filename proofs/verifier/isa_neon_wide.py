"""ARMv8.0 NEON widening (long/wide), pairwise integer, and zero-compare ISA plugin.

Auto-discovered by ``isa_ext.py`` on core decoder miss; zero cache impact on
functions that do not execute these opcodes.

Covers 32 opcodes:
  - 16 widening 3-different (low & *2 upper half):
      VSADDL, VUADDL, VSADDW, VUADDW, VSSUBL, VUSUBL, VSSUBW, VUSUBW,
      VSMULL, VUMULL, VSMLAL, VUMLAL, VSMLSL, VUMLSL, VSABDL, VUABDL
  - 5 pairwise 3-same:
      VADDP, VSMAXP, VSMINP, VUMAXP, VUMINP
  - 4 pairwise widening 2-reg:
      VSADDLP, VUADDLP, VSADALP, VUADALP
  - 2 across-vector long:
      VSADDLV, VUADDLV
  - 5 vector compare-against-zero:
      VCMEQ_Z, VCMGT_Z, VCMGE_Z, VCMLT_Z, VCMLE_Z
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import z3

from aarch64_decode import Insn
from aarch64_sem import SymState

_WIDE_3DIFF_TABLE: Dict[Tuple[int, int], str] = {
    (0, 0x0): "VSADDL",
    (1, 0x0): "VUADDL",
    (0, 0x1): "VSADDW",
    (1, 0x1): "VUADDW",
    (0, 0x2): "VSSUBL",
    (1, 0x2): "VUSUBL",
    (0, 0x3): "VSSUBW",
    (1, 0x3): "VUSUBW",
    (0, 0x7): "VSABDL",
    (1, 0x7): "VUABDL",
    (0, 0x8): "VSMLAL",
    (1, 0x8): "VUMLAL",
    (0, 0xA): "VSMLSL",
    (1, 0xA): "VUMLSL",
    (0, 0xC): "VSMULL",
    (1, 0xC): "VUMULL",
}

_PAIR_3SAME_TABLE: Dict[Tuple[int, int], str] = {
    (0, 0x17): "VADDP",
    (0, 0x14): "VSMAXP",
    (0, 0x15): "VSMINP",
    (1, 0x14): "VUMAXP",
    (1, 0x15): "VUMINP",
}

_MISC_2REG_TABLE: Dict[Tuple[int, int], str] = {
    (0, 0x02): "VSADDLP",
    (1, 0x02): "VUADDLP",
    (0, 0x06): "VSADALP",
    (1, 0x06): "VUADALP",
    (0, 0x08): "VCMGT_Z",
    (1, 0x08): "VCMGE_Z",
    (0, 0x09): "VCMEQ_Z",
    (1, 0x09): "VCMLE_Z",
    (0, 0x0A): "VCMLT_Z",
}

NEON_WIDE_OPS = frozenset(
    list(_WIDE_3DIFF_TABLE.values())
    + list(_PAIR_3SAME_TABLE.values())
    + list(_MISC_2REG_TABLE.values())
    + ["VSADDLV", "VUADDLV"]
)


def _split_lanes(
    vec: z3.BitVecRef, ebits: int, nlanes: int, base_bit: int = 0
) -> List[z3.BitVecRef]:
    return [
        z3.Extract(base_bit + (i + 1) * ebits - 1, base_bit + i * ebits, vec)
        for i in range(nlanes)
    ]


def _pack_lanes(lanes: List[z3.BitVecRef]) -> z3.BitVecRef:
    if len(lanes) == 1:
        return lanes[0]
    return z3.Concat(*reversed(lanes))


def _ext(v: z3.BitVecRef, extra_bits: int, signed: bool) -> z3.BitVecRef:
    return z3.SignExt(extra_bits, v) if signed else z3.ZeroExt(extra_bits, v)


def decode_ext_insn(w: int, pc: int) -> Optional[Insn]:
    """Decode NEON widening, pairwise, and zero-compare instructions."""
    q = (w >> 30) & 1
    u = (w >> 29) & 1
    sz = (w >> 22) & 3
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F

    # 1. Three-different widening (ADDL/ADDW/SUBL/SUBW/MULL/MLAL/MLSL/ABDL + *2).
    if (w & 0x9F200C00) == 0x0E200000 and sz <= 2:
        op4 = (w >> 12) & 0xF
        op = _WIDE_3DIFF_TABLE.get((u, op4))
        if op is not None:
            rm = (w >> 16) & 0x1F
            return Insn(op, rd=rd, rn=rn, rm=rm, sf=q, extra={"sz": sz})

    # 2. Three-same pairwise (ADDP/SMAXP/SMINP/UMAXP/UMINP).
    if (w & 0x9F200400) == 0x0E200400:
        op5 = (w >> 11) & 0x1F
        op = _PAIR_3SAME_TABLE.get((u, op5))
        if op is not None:
            if op == "VADDP":
                if q == 0 and sz == 3:
                    return None
            elif sz > 2:
                return None
            rm = (w >> 16) & 0x1F
            return Insn(op, rd=rd, rn=rn, rm=rm, sf=q, extra={"sz": sz})

    # 3. Across-vector long (SADDLV / UADDLV): 0 Q U 01110 sz 11000 00011 10 Rn Rd.
    if (w & 0x9F3FFC00) == 0x0E303800 and sz <= 2:
        if q == 0 and sz == 2:
            return None
        op = "VUADDLV" if u else "VSADDLV"
        return Insn(op, rd=rd, rn=rn, sf=q, extra={"sz": sz})

    # 4. Two-register misc: SADDLP/UADDLP/SADALP/UADALP & zero-compares.
    if (w & 0x9F3F0C00) == 0x0E200800:
        op5 = (w >> 12) & 0x1F
        op = _MISC_2REG_TABLE.get((u, op5))
        if op is not None:
            if op in ("VSADDLP", "VUADDLP", "VSADALP", "VUADALP"):
                if sz > 2:
                    return None
            elif q == 0 and sz == 3:
                return None
            return Insn(op, rd=rd, rn=rn, sf=q, extra={"sz": sz})

    return None


def step_ext_insn(
    st: SymState,
    insn: Insn,
    reloc: object,
    func: object,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one NEON widening, pairwise, or zero-compare instruction."""
    del reloc, func, obligations
    op = insn.op
    if op not in NEON_WIDE_OPS:
        return None

    next_pc = st.pc + 4
    q = insn.sf
    sz = int(insn.extra["sz"])

    # 1. Widening 3-different ops (always write 128-bit Vd).
    if op in (
        "VSADDL", "VUADDL", "VSADDW", "VUADDW",
        "VSSUBL", "VUSUBL", "VSSUBW", "VUSUBW",
        "VSMULL", "VUMULL", "VSMLAL", "VUMLAL",
        "VSMLSL", "VUMLSL", "VSABDL", "VUABDL",
    ):
        signed = op[1] == "S"
        is_wide = op.endswith("W")
        src_bits = 8 << sz
        dst_bits = 2 * src_bits
        nlanes = 128 // dst_bits
        base_bit = 64 if q else 0

        vn = st.read_vreg(insn.rn, 128)
        vm = st.read_vreg(insn.rm, 128)
        if is_wide:
            a_lanes = _split_lanes(vn, dst_bits, nlanes, 0)
        else:
            a_lanes = [
                _ext(x, src_bits, signed) for x in _split_lanes(vn, src_bits, nlanes, base_bit)
            ]
        b_lanes = [_ext(x, src_bits, signed) for x in _split_lanes(vm, src_bits, nlanes, base_bit)]

        acc_lanes: Optional[List[z3.BitVecRef]] = None
        if op in ("VSMLAL", "VUMLAL", "VSMLSL", "VUMLSL"):
            acc_lanes = _split_lanes(st.read_vreg(insn.rd, 128), dst_bits, nlanes, 0)

        out: List[z3.BitVecRef] = []
        for i in range(nlanes):
            a, b = a_lanes[i], b_lanes[i]
            if op in ("VSADDL", "VUADDL", "VSADDW", "VUADDW"):
                r = a + b
            elif op in ("VSSUBL", "VUSUBL", "VSSUBW", "VUSUBW"):
                r = a - b
            elif op in ("VSMULL", "VUMULL"):
                r = a * b
            elif op in ("VSMLAL", "VUMLAL"):
                assert acc_lanes is not None
                r = acc_lanes[i] + (a * b)
            elif op in ("VSMLSL", "VUMLSL"):
                assert acc_lanes is not None
                r = acc_lanes[i] - (a * b)
            elif op == "VSABDL":
                r = z3.If(a >= b, a - b, b - a)
            else:  # VUABDL
                r = z3.If(z3.UGE(a, b), a - b, b - a)
            out.append(r)
        st.write_vreg(insn.rd, _pack_lanes(out))
        st.pc = next_pc
        return [("next", st)]

    # 2. Pairwise 3-same ops.
    if op in ("VADDP", "VSMAXP", "VSMINP", "VUMAXP", "VUMINP"):
        vbits = 128 if q else 64
        ebits = 8 << sz
        nlanes = vbits // ebits
        concat = (
            _split_lanes(st.read_vreg(insn.rn, vbits), ebits, nlanes)
            + _split_lanes(st.read_vreg(insn.rm, vbits), ebits, nlanes)
        )
        out = []
        for i in range(nlanes):
            a, b = concat[2 * i], concat[2 * i + 1]
            if op == "VADDP":
                r = a + b
            elif op == "VSMAXP":
                r = z3.If(a >= b, a, b)
            elif op == "VSMINP":
                r = z3.If(a <= b, a, b)
            elif op == "VUMAXP":
                r = z3.If(z3.UGE(a, b), a, b)
            else:  # VUMINP
                r = z3.If(z3.ULE(a, b), a, b)
            out.append(r)
        st.write_vreg(insn.rd, _pack_lanes(out))
        st.pc = next_pc
        return [("next", st)]

    # 3. Pairwise widening (SADDLP / UADDLP / SADALP / UADALP).
    if op in ("VSADDLP", "VUADDLP", "VSADALP", "VUADALP"):
        signed = op[1] == "S"
        accum = op in ("VSADALP", "VUADALP")
        vbits = 128 if q else 64
        src_bits = 8 << sz
        dst_bits = 2 * src_bits
        dst_lanes = vbits // dst_bits
        src = _split_lanes(st.read_vreg(insn.rn, vbits), src_bits, dst_lanes * 2)
        acc = _split_lanes(st.read_vreg(insn.rd, vbits), dst_bits, dst_lanes) if accum else None
        out = []
        for i in range(dst_lanes):
            p = _ext(src[2 * i], src_bits, signed) + _ext(src[2 * i + 1], src_bits, signed)
            out.append((acc[i] + p) if acc is not None else p)
        st.write_vreg(insn.rd, _pack_lanes(out))
        st.pc = next_pc
        return [("next", st)]

    # 4. Across-vector long (SADDLV / UADDLV -> scalar in low dst_bits of Vd).
    if op in ("VSADDLV", "VUADDLV"):
        signed = op == "VSADDLV"
        vbits = 128 if q else 64
        src_bits = 8 << sz
        dst_bits = 2 * src_bits
        nlanes = vbits // src_bits
        lanes = _split_lanes(st.read_vreg(insn.rn, vbits), src_bits, nlanes)
        total = _ext(lanes[0], src_bits, signed)
        for lane in lanes[1:]:
            total = total + _ext(lane, src_bits, signed)
        st.write_vreg(insn.rd, z3.ZeroExt(128 - dst_bits, total))
        st.pc = next_pc
        return [("next", st)]

    # 5. Vector compare-against-zero (CMEQ/CMGT/CMGE/CMLT/CMLE #0).
    vbits = 128 if q else 64
    ebits = 8 << sz
    nlanes = vbits // ebits
    zero = z3.BitVecVal(0, ebits)
    ones = z3.BitVecVal((1 << ebits) - 1, ebits)
    lanes = _split_lanes(st.read_vreg(insn.rn, vbits), ebits, nlanes)
    out = []
    for a in lanes:
        if op == "VCMEQ_Z":
            cond = a == zero
        elif op == "VCMGT_Z":
            cond = a > zero
        elif op == "VCMGE_Z":
            cond = a >= zero
        elif op == "VCMLT_Z":
            cond = a < zero
        else:  # VCMLE_Z
            cond = a <= zero
        out.append(z3.If(cond, ones, zero))
    st.write_vreg(insn.rd, _pack_lanes(out))
    st.pc = next_pc
    return [("next", st)]
