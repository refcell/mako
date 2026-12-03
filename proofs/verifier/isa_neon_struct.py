"""ARMv8.0/v8.2 NEON structure load/store (LD2-4/ST2-4/LD1R-4R) & saturating arithmetic plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv64, check_mem_access
from obj_loader import FuncImage, Reloc

NEON_STRUCT_OPS = frozenset({
    "VLD2", "VST2", "VLD3", "VST3", "VLD4", "VST4",
    "VLD1R", "VLD2R", "VLD3R", "VLD4R",
    "VSQADD", "VUQADD", "VSQSUB", "VUQSUB",
    "VSHADD", "VUHADD", "VSRHADD", "VURHADD", "VSHSUB", "VUHSUB",
    "VSABD", "VUABD", "VSABA", "VUABA",
    "VSQXTN", "VUQXTN", "VSQXTUN", "VXTN",
})

_STRUCT_OP_NREGS = {8: 2, 4: 3, 0: 4}

_THREE_SAME_OPS = {
    (0, 0x00): ("VSHADD", 2),
    (1, 0x00): ("VUHADD", 2),
    (0, 0x01): ("VSQADD", 3),
    (1, 0x01): ("VUQADD", 3),
    (0, 0x02): ("VSRHADD", 2),
    (1, 0x02): ("VURHADD", 2),
    (0, 0x04): ("VSHSUB", 2),
    (1, 0x04): ("VUHSUB", 2),
    (0, 0x05): ("VSQSUB", 3),
    (1, 0x05): ("VUQSUB", 3),
    (0, 0x0E): ("VSABD", 2),
    (1, 0x0E): ("VUABD", 2),
    (0, 0x0F): ("VSABA", 2),
    (1, 0x0F): ("VUABA", 2),
}

_NARROW_OPS = {
    0x0E212800: "VXTN",
    0x2E212800: "VSQXTUN",
    0x0E214800: "VSQXTN",
    0x2E214800: "VUQXTN",
}


def _split_lanes(v: z3.BitVecRef, ebits: int, nlanes: int) -> List[z3.BitVecRef]:
    return [z3.Extract((i + 1) * ebits - 1, i * ebits, v) for i in range(nlanes)]


def _pack_lanes(lanes: List[z3.BitVecRef]) -> z3.BitVecRef:
    return lanes[0] if len(lanes) == 1 else z3.Concat(*reversed(lanes))


def _clamp_signed(val: z3.BitVecRef, dst_bits: int) -> z3.BitVecRef:
    w = val.size()
    hi = z3.BitVecVal((1 << (dst_bits - 1)) - 1, w)
    lo = z3.BitVecVal(-(1 << (dst_bits - 1)), w)
    hi_d = z3.BitVecVal((1 << (dst_bits - 1)) - 1, dst_bits)
    lo_d = z3.BitVecVal(1 << (dst_bits - 1), dst_bits)
    return z3.If(val > hi, hi_d, z3.If(val < lo, lo_d, z3.Extract(dst_bits - 1, 0, val)))


def decode_neon_struct(w: int, pc: int) -> Optional[Insn]:
    """Decode NEON LD2/3/4, ST2/3/4, LD1R/2R/3R/4R, saturating/halving/ABD, and *XTN ops."""
    del pc
    # Multi-register interleaved structure LD2/ST2, LD3/ST3, LD4/ST4 (no-offset & post-index)
    if (w & 0xBFBF0000) == 0x0C000000:
        nregs = _STRUCT_OP_NREGS.get((w >> 12) & 0xF)
        if nregs is not None:
            q = (w >> 30) & 1
            sz = (w >> 10) & 3
            if q == 0 and sz == 3:
                return None
            is_load = bool((w >> 22) & 1)
            op = f"VLD{nregs}" if is_load else f"VST{nregs}"
            return Insn(
                op=op, sf=q, rt=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=1 << sz, mode="off", extra=nregs, raw=w,
            )
    if (w & 0xBFA00000) == 0x0C800000:
        nregs = _STRUCT_OP_NREGS.get((w >> 12) & 0xF)
        if nregs is not None:
            q = (w >> 30) & 1
            sz = (w >> 10) & 3
            if q == 0 and sz == 3:
                return None
            is_load = bool((w >> 22) & 1)
            op = f"VLD{nregs}" if is_load else f"VST{nregs}"
            return Insn(
                op=op, sf=q, rt=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=1 << sz, mode="post", extra=nregs, raw=w,
            )

    # Load single structure and replicate to all lanes: LD1R / LD2R / LD3R / LD4R
    if (w & 0xBFDFD000) == 0x0D40C000:
        r_bit = (w >> 21) & 1
        s_bit = (w >> 13) & 1
        nregs = 1 + r_bit + (2 * s_bit)
        q = (w >> 30) & 1
        sz = (w >> 10) & 3
        return Insn(
            op=f"VLD{nregs}R", sf=q, rt=w & 0x1F, rn=(w >> 5) & 0x1F,
            size=1 << sz, mode="off", extra=nregs, raw=w,
        )
    if (w & 0xBFC0D000) == 0x0DC0C000:
        r_bit = (w >> 21) & 1
        s_bit = (w >> 13) & 1
        nregs = 1 + r_bit + (2 * s_bit)
        q = (w >> 30) & 1
        sz = (w >> 10) & 3
        return Insn(
            op=f"VLD{nregs}R", sf=q, rt=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            size=1 << sz, mode="post", extra=nregs, raw=w,
        )

    # Vector 3-same saturating, halving, and absolute-difference integer ops
    if (w & 0x9F200400) == 0x0E200400:
        u = (w >> 29) & 1
        op5 = (w >> 11) & 0x1F
        entry = _THREE_SAME_OPS.get((u, op5))
        if entry is not None:
            op, max_sz = entry
            q = (w >> 30) & 1
            sz = (w >> 22) & 3
            if sz <= max_sz and not (q == 0 and sz == 3):
                return Insn(
                    op=op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                    size=1 << sz, raw=w,
                )

    # Vector 2-reg misc saturating & plain extract-narrow: SQXTN/UQXTN/SQXTUN/XTN (+ *2)
    nop = _NARROW_OPS.get(w & 0xBF3FFC00)
    if nop is not None:
        sz = (w >> 22) & 3
        if sz <= 2:
            return Insn(
                op=nop, sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=1 << sz, raw=w,
            )

    return None


def step_neon_struct(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> List[Tuple[str, SymState]]:
    """Execute one decoded NEON structure load/store or saturating arithmetic instruction."""
    del reloc, func
    op = insn.op
    if op not in NEON_STRUCT_OPS:
        return None
    next_pc = st.pc + 4

    # 1. Interleaved structure LD2/3/4 & ST2/3/4
    if op in ("VLD2", "VST2", "VLD3", "VST3", "VLD4", "VST4"):
        stride = 16 if insn.sf else 8
        esize = insn.size
        nregs = int(insn.extra)
        nlanes = stride // esize
        total_b = stride * nregs
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        is_store = op.startswith("VST")
        check_mem_access(st, base, total_b, is_store, obligations, f"{op.lower()}_0x{st.pc:x}")
        if is_store:
            reg_lanes = [
                _split_lanes(st.read_vreg((insn.rt + k) % 32, stride * 8), esize * 8, nlanes)
                for k in range(nregs)
            ]
            for j in range(nlanes):
                for k in range(nregs):
                    off_a = base + bv64((j * nregs + k) * esize)
                    st.mem = st.mem.store(off_a, reg_lanes[k][j], esize)
        else:
            loaded: List[List[z3.BitVecRef]] = [[] for _ in range(nregs)]
            for j in range(nlanes):
                for k in range(nregs):
                    off_a = base + bv64((j * nregs + k) * esize)
                    loaded[k].append(st.mem.load(off_a, esize))
            for k in range(nregs):
                st.write_vreg((insn.rt + k) % 32, _pack_lanes(loaded[k]))
        if insn.mode == "post":
            inc = bv64(total_b) if insn.rm == 31 else st.read_reg(insn.rm, 1)
            st.write_reg(insn.rn, base + inc, 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    # 2. Load-and-replicate LD1R / LD2R / LD3R / LD4R
    if op in ("VLD1R", "VLD2R", "VLD3R", "VLD4R"):
        stride = 16 if insn.sf else 8
        esize = insn.size
        nregs = int(insn.extra)
        nlanes = stride // esize
        total_b = esize * nregs
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        check_mem_access(st, base, total_b, False, obligations, f"{op.lower()}_0x{st.pc:x}")
        for k in range(nregs):
            elem = st.mem.load(base + bv64(k * esize), esize)
            vec = elem if nlanes == 1 else z3.Concat(*([elem] * nlanes))
            st.write_vreg((insn.rt + k) % 32, vec)
        if insn.mode == "post":
            inc = bv64(total_b) if insn.rm == 31 else st.read_reg(insn.rm, 1)
            st.write_reg(insn.rn, base + inc, 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    # 3. Extract-narrow: XTN, SQXTN, UQXTN, SQXTUN (Q=0 low 64b, Q=1 insert high 64b)
    if op in ("VXTN", "VSQXTN", "VUQXTN", "VSQXTUN"):
        dst_bits = insn.size * 8
        src_bits = dst_bits * 2
        nlanes = 64 // dst_bits
        lanes = _split_lanes(st.read_vreg(insn.rn, 128), src_bits, nlanes)
        out: List[z3.BitVecRef] = []
        max_u = z3.BitVecVal((1 << dst_bits) - 1, src_bits)
        max_u_d = z3.BitVecVal((1 << dst_bits) - 1, dst_bits)
        zero_s = z3.BitVecVal(0, src_bits)
        zero_d = z3.BitVecVal(0, dst_bits)
        for x in lanes:
            if op == "VXTN":
                out.append(z3.Extract(dst_bits - 1, 0, x))
            elif op == "VSQXTN":
                out.append(_clamp_signed(x, dst_bits))
            elif op == "VUQXTN":
                out.append(z3.If(z3.UGT(x, max_u), max_u_d, z3.Extract(dst_bits - 1, 0, x)))
            else:  # VSQXTUN
                out.append(
                    z3.If(
                        x < zero_s,
                        zero_d,
                        z3.If(x > max_u, max_u_d, z3.Extract(dst_bits - 1, 0, x)),
                    )
                )
        packed64 = _pack_lanes(out)
        if insn.sf:
            vd_lo = z3.Extract(63, 0, st.read_vreg(insn.rd, 128))
            st.write_vreg(insn.rd, z3.Concat(packed64, vd_lo))
        else:
            st.write_vreg(insn.rd, packed64)
        st.pc = next_pc
        return [("next", st)]

    # 4. 3-same saturating, halving, and absolute-difference ops
    nbits = 128 if insn.sf else 64
    ebits = insn.size * 8
    nlanes = nbits // ebits
    la = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
    lb = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nlanes)
    ld = (
        _split_lanes(st.read_vreg(insn.rd, nbits), ebits, nlanes)
        if op in ("VSABA", "VUABA") else []
    )
    max_u = z3.BitVecVal((1 << ebits) - 1, ebits)
    zero_e = z3.BitVecVal(0, ebits)
    one_w = z3.BitVecVal(1, ebits + 1)
    zero_w = z3.BitVecVal(0, ebits + 1)
    res: List[z3.BitVecRef] = []
    for i, (a, b) in enumerate(zip(la, lb)):
        if op == "VSQADD":
            res.append(_clamp_signed(z3.SignExt(1, a) + z3.SignExt(1, b), ebits))
        elif op == "VUQADD":
            s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
            res.append(
                z3.If(
                    z3.Extract(ebits, ebits, s) == z3.BitVecVal(1, 1),
                    max_u,
                    z3.Extract(ebits - 1, 0, s),
                )
            )
        elif op == "VSQSUB":
            res.append(_clamp_signed(z3.SignExt(1, a) - z3.SignExt(1, b), ebits))
        elif op == "VUQSUB":
            res.append(z3.If(z3.ULT(a, b), zero_e, a - b))
        elif op == "VSHADD":
            res.append(z3.Extract(ebits, 1, z3.SignExt(1, a) + z3.SignExt(1, b)))
        elif op == "VUHADD":
            res.append(z3.Extract(ebits, 1, z3.ZeroExt(1, a) + z3.ZeroExt(1, b)))
        elif op == "VSRHADD":
            res.append(z3.Extract(ebits, 1, z3.SignExt(1, a) + z3.SignExt(1, b) + one_w))
        elif op == "VURHADD":
            res.append(z3.Extract(ebits, 1, z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + one_w))
        elif op == "VSHSUB":
            res.append(z3.Extract(ebits, 1, z3.SignExt(1, a) - z3.SignExt(1, b)))
        elif op == "VUHSUB":
            res.append(z3.Extract(ebits, 1, z3.ZeroExt(1, a) - z3.ZeroExt(1, b)))
        elif op in ("VSABD", "VSABA"):
            d = z3.SignExt(1, a) - z3.SignExt(1, b)
            ad = z3.Extract(ebits - 1, 0, z3.If(d < zero_w, -d, d))
            res.append(ld[i] + ad if op == "VSABA" else ad)
        else:  # VUABD, VUABA
            ad = z3.If(z3.UGE(a, b), a - b, b - a)
            res.append(ld[i] + ad if op == "VUABA" else ad)
    st.write_vreg(insn.rd, _pack_lanes(res))
    st.pc = next_pc
    return [("next", st)]


decode_ext_insn = decode_neon_struct
step_ext_insn = step_neon_struct
