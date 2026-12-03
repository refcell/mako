"""Extended NEON/SIMD ALU, compare, permute, element-move, reduction, and LD1/ST1 plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn, _ctz5
from aarch64_sem import SymState, _clz_bv, _rbit_bv, bv64, check_mem_access
from obj_loader import FuncImage, Reloc

NEON_EXT_OPS = frozenset({
    "VSHL_IMM", "VUSHR_IMM", "VSSHR_IMM",
    "VCMEQ", "VCMEQ_Z", "VCMGT", "VCMHI", "VCMHS", "VCMTST",
    "VUZP1", "VUZP2", "VZIP1", "VZIP2", "VTRN1", "VTRN2",
    "VSMOV", "VINS_E", "VDUP_E", "VMUL",
    "VUMAXV", "VUMINV", "VADDV",
    "VLD1", "VST1",
    "VCNT", "VCLZ", "VRBIT", "VABS", "VNEG",
    "VSMAX", "VSMIN", "VUMAX", "VUMIN",
    "VUSHL", "VSSHL", "SDOT", "UDOT",
})

_PERM_OPCODES = {1: "VUZP1", 2: "VTRN1", 3: "VZIP1", 5: "VUZP2", 6: "VTRN2", 7: "VZIP2"}
_LDST1_NREGS = {7: 1, 10: 2, 6: 3, 2: 4}


def _split_lanes(v: z3.BitVecRef, ebits: int, nlanes: int) -> List[z3.BitVecRef]:
    return [z3.Extract((i + 1) * ebits - 1, i * ebits, v) for i in range(nlanes)]


def decode_neon_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode extended NEON shifts, compares, permutes, SMOV/INS/DUP, MUL, reductions, LD1/ST1."""
    # Vector shifts by immediate: SHL, USHR, SSHR (immh != 0)
    immh = (w >> 19) & 0xF
    if immh != 0:
        sh_mask = w & 0xBF80FC00
        if sh_mask in (0x0F005400, 0x2F000400, 0x0F000400):
            q = (w >> 30) & 1
            esh = immh.bit_length() - 1
            ebits = 8 << esh
            if q == 0 and ebits == 64:
                return None
            imm7 = (w >> 16) & 0x7F
            if sh_mask == 0x0F005400:
                op, amt = "VSHL_IMM", imm7 - ebits
            elif sh_mask == 0x2F000400:
                op, amt = "VUSHR_IMM", 2 * ebits - imm7
            else:
                op, amt = "VSSHR_IMM", 2 * ebits - imm7
            return Insn(
                op=op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=ebits // 8, shift_amt=amt, raw=w,
            )

    # Vector compares (3-same: CMEQ, CMGT, CMHI, CMHS, CMTST) and CMEQ #0 (2-reg misc)
    cmp3_map = {
        0x2E208C00: "VCMEQ",
        0x0E203400: "VCMGT",
        0x2E203400: "VCMHI",
        0x2E203C00: "VCMHS",
        0x0E208C00: "VCMTST",
    }
    cmp_op = cmp3_map.get(w & 0xBF20FC00)
    if cmp_op is not None:
        q = (w >> 30) & 1
        sz = (w >> 22) & 3
        if q == 0 and sz == 3:
            return None
        return Insn(
            op=cmp_op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
            size=1 << sz, raw=w,
        )
    if (w & 0xBF3FFC00) == 0x0E209800:
        q = (w >> 30) & 1
        sz = (w >> 22) & 3
        if q == 0 and sz == 3:
            return None
        return Insn(op="VCMEQ_Z", sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << sz, raw=w)

    # Vector MUL (.8B/.16B/.4H/.8H/.2S/.4S)
    if (w & 0xBF20FC00) == 0x0E209C00:
        sz = (w >> 22) & 3
        if sz <= 2:
            return Insn(
                op="VMUL", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                rm=(w >> 16) & 0x1F, size=1 << sz, raw=w,
            )

    # Permutes: UZP1/2, ZIP1/2, TRN1/2
    if (w & 0xBF208C00) == 0x0E000800:
        opc = (w >> 12) & 7
        pop = _PERM_OPCODES.get(opc)
        if pop is not None:
            q = (w >> 30) & 1
            sz = (w >> 22) & 3
            if not (q == 0 and sz == 3):
                return Insn(
                    op=pop, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                    size=1 << sz, raw=w,
                )

    # SMOV, INS (elem-to-elem), DUP (elem)
    if (w & 0xBFE0FC00) == 0x0E002C00:
        shift, idx = _ctz5((w >> 16) & 0x1F)
        return Insn(
            op="VSMOV", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
            size=1 << shift, extra=idx, raw=w,
        )
    if (w & 0xFFE08400) == 0x6E000400:
        shift, dst_idx = _ctz5((w >> 16) & 0x1F)
        src_idx = ((w >> 11) & 0xF) >> shift
        return Insn(
            op="VINS_E", rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << shift,
            extra=dst_idx, imm=src_idx, raw=w,
        )
    if (w & 0xBFE0FC00) == 0x0E000400:
        shift, src_idx = _ctz5((w >> 16) & 0x1F)
        q = (w >> 30) & 1
        if not (q == 0 and shift == 3):
            return Insn(
                op="VDUP_E", sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                size=1 << shift, extra=src_idx, raw=w,
            )

    # Across-vector reductions: UMAXV, UMINV, ADDV
    red_map = {0x2E30A800: "VUMAXV", 0x2E31A800: "VUMINV", 0x0E31B800: "VADDV"}
    rop = red_map.get(w & 0xBF3FFC00)
    if rop is not None:
        sz = (w >> 22) & 3
        if sz <= 2:
            return Insn(
                op=rop, sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << sz, raw=w,
            )

    # LD1 / ST1 (multiple structures: 1..4 contiguous 8B/16B registers, no-offset or post-index)
    if (w & 0xBFBF0000) == 0x0C000000:
        nregs = _LDST1_NREGS.get((w >> 12) & 0xF)
        if nregs is not None:
            is_load = bool((w >> 22) & 1)
            return Insn(
                op="VLD1" if is_load else "VST1", sf=(w >> 30) & 1, rt=w & 0x1F,
                rn=(w >> 5) & 0x1F, mode="off", extra=nregs, raw=w,
            )
    if (w & 0xBFA00000) == 0x0C800000:
        nregs = _LDST1_NREGS.get((w >> 12) & 0xF)
        if nregs is not None:
            is_load = bool((w >> 22) & 1)
            rm = (w >> 16) & 0x1F
            return Insn(
                op="VLD1" if is_load else "VST1", sf=(w >> 30) & 1, rt=w & 0x1F,
                rn=(w >> 5) & 0x1F, rm=rm, mode="post", extra=nregs, raw=w,
            )

    # Vector 2-reg misc: CNT, CLZ, RBIT, ABS, NEG
    if (w & 0xBFFFFC00) == 0x0E205800:
        return Insn(op="VCNT", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1, raw=w)
    if (w & 0xBFFFFC00) == 0x2E605800:
        return Insn(op="VRBIT", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1, raw=w)
    if (w & 0xBF3FFC00) == 0x2E204800:
        sz = (w >> 22) & 3
        if sz <= 2:
            return Insn(
                op="VCLZ", sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << sz, raw=w,
            )
    if (w & 0xBF3FFC00) in (0x0E20B800, 0x2E20B800):
        q = (w >> 30) & 1
        sz = (w >> 22) & 3
        if not (q == 0 and sz == 3):
            op = "VNEG" if ((w >> 29) & 1) else "VABS"
            return Insn(op=op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, size=1 << sz, raw=w)

    # Vector SMAX/SMIN/UMAX/UMIN, USHL/SSHL, and ARMv8.2 SDOT/UDOT
    mm_map = {
        0x0E206400: "VSMAX", 0x0E206C00: "VSMIN",
        0x2E206400: "VUMAX", 0x2E206C00: "VUMIN",
    }
    mm_op = mm_map.get(w & 0xBF20FC00)
    if mm_op is not None:
        sz = (w >> 22) & 3
        if sz <= 2:
            return Insn(
                op=mm_op, sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F,
                rm=(w >> 16) & 0x1F, size=1 << sz, raw=w,
            )
    if (w & 0xBF20FC00) in (0x0E204400, 0x2E204400):
        q = (w >> 30) & 1
        sz = (w >> 22) & 3
        if not (q == 0 and sz == 3):
            op = "VUSHL" if ((w >> 29) & 1) else "VSSHL"
            return Insn(
                op=op, sf=q, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F,
                size=1 << sz, raw=w,
            )
    if (w & 0xBFE0FC00) in (0x0E809400, 0x2E809400):
        op = "UDOT" if ((w >> 29) & 1) else "SDOT"
        return Insn(
            op=op, sf=(w >> 30) & 1, rd=w & 0x1F, rn=(w >> 5) & 0x1F, rm=(w >> 16) & 0x1F, raw=w,
        )

    return None


def step_neon_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one extended NEON/SIMD instruction symbolically."""
    op = insn.op
    if op not in NEON_EXT_OPS:
        return None
    next_pc = st.pc + 4

    if op in ("VSHL_IMM", "VUSHR_IMM", "VSSHR_IMM"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = nbits // ebits
        lanes = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
        sh = z3.BitVecVal(insn.shift_amt, ebits)
        if op == "VSHL_IMM":
            out = [x << sh for x in lanes]
        elif op == "VUSHR_IMM":
            out = [
                z3.BitVecVal(0, ebits) if insn.shift_amt >= ebits else z3.LShR(x, sh)
                for x in lanes
            ]
        else:
            clamped = z3.BitVecVal(min(insn.shift_amt, ebits - 1), ebits)
            out = [x >> clamped for x in lanes]
        st.write_vreg(insn.rd, z3.Concat(*reversed(out)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VCMEQ", "VCMEQ_Z", "VCMGT", "VCMHI", "VCMHS", "VCMTST"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = nbits // ebits
        a_l = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
        b_l = (
            [z3.BitVecVal(0, ebits)] * nlanes
            if op == "VCMEQ_Z"
            else _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nlanes)
        )
        ones = z3.BitVecVal((1 << ebits) - 1, ebits)
        zero = z3.BitVecVal(0, ebits)
        out: List[z3.BitVecRef] = []
        for a, b in zip(a_l, b_l):
            if op in ("VCMEQ", "VCMEQ_Z"):
                cond = a == b
            elif op == "VCMGT":
                cond = a > b
            elif op == "VCMHI":
                cond = z3.UGT(a, b)
            elif op == "VCMHS":
                cond = z3.UGE(a, b)
            else:
                cond = (a & b) != zero
            out.append(z3.If(cond, ones, zero))
        st.write_vreg(insn.rd, z3.Concat(*reversed(out)))
        st.pc = next_pc
        return [("next", st)]

    if op == "VMUL":
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = nbits // ebits
        a_l = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
        b_l = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nlanes)
        st.write_vreg(insn.rd, z3.Concat(*reversed([a * b for a, b in zip(a_l, b_l)])))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VUZP1", "VUZP2", "VZIP1", "VZIP2", "VTRN1", "VTRN2"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = nbits // ebits
        a_l = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
        b_l = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nlanes)
        if op == "VUZP1":
            comb = a_l + b_l
            out = [comb[2 * i] for i in range(nlanes)]
        elif op == "VUZP2":
            comb = a_l + b_l
            out = [comb[2 * i + 1] for i in range(nlanes)]
        elif op == "VZIP1":
            out = [v for pair in zip(a_l[: nlanes // 2], b_l[: nlanes // 2]) for v in pair]
        elif op == "VZIP2":
            out = [v for pair in zip(a_l[nlanes // 2 :], b_l[nlanes // 2 :]) for v in pair]
        elif op == "VTRN1":
            out = [v for i in range(0, nlanes, 2) for v in (a_l[i], b_l[i])]
        else:
            out = [v for i in range(1, nlanes, 2) for v in (a_l[i], b_l[i])]
        st.write_vreg(insn.rd, z3.Concat(*reversed(out)))
        st.pc = next_pc
        return [("next", st)]

    if op == "VSMOV":
        ebits = insn.size * 8
        lo = insn.extra * ebits
        elem = z3.Extract(lo + ebits - 1, lo, st.read_vreg(insn.rn, 128))
        w_out = 64 if insn.sf else 32
        st.write_reg(insn.rd, z3.SignExt(w_out - ebits, elem), insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op == "VINS_E":
        ebits = insn.size * 8
        s_lo = insn.imm * ebits
        src_elem = z3.Extract(s_lo + ebits - 1, s_lo, st.read_vreg(insn.rn, 128))
        d_lo = insn.extra * ebits
        d_hi = d_lo + ebits - 1
        cur = st.read_vreg(insn.rd, 128)
        parts: List[z3.BitVecRef] = []
        if d_hi < 127:
            parts.append(z3.Extract(127, d_hi + 1, cur))
        parts.append(src_elem)
        if d_lo > 0:
            parts.append(z3.Extract(d_lo - 1, 0, cur))
        st.write_vreg(insn.rd, parts[0] if len(parts) == 1 else z3.Concat(*parts))
        st.pc = next_pc
        return [("next", st)]

    if op == "VDUP_E":
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        s_lo = insn.extra * ebits
        elem = z3.Extract(s_lo + ebits - 1, s_lo, st.read_vreg(insn.rn, 128))
        st.write_vreg(insn.rd, z3.Concat(*([elem] * (nbits // ebits))))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VUMAXV", "VUMINV", "VADDV"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        lanes = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nbits // ebits)
        acc = lanes[0]
        for x in lanes[1:]:
            if op == "VUMAXV":
                acc = z3.If(z3.UGT(x, acc), x, acc)
            elif op == "VUMINV":
                acc = z3.If(z3.ULT(x, acc), x, acc)
            else:
                acc = acc + x
        st.write_vreg(insn.rd, acc)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VLD1", "VST1"):
        stride = 16 if insn.sf else 8
        nregs = insn.extra
        total_b = stride * nregs
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        is_store = op == "VST1"
        check_mem_access(st, base, total_b, is_store, obligations, f"{op.lower()}_0x{st.pc:x}")
        for k in range(nregs):
            reg_i = (insn.rt + k) % 32
            off_a = base + bv64(k * stride)
            if is_store:
                st.mem = st.mem.store(off_a, st.read_vreg(reg_i, stride * 8), stride)
            else:
                st.write_vreg(reg_i, st.mem.load(off_a, stride))
        if insn.mode == "post":
            inc = bv64(total_b) if insn.rm == 31 else st.read_reg(insn.rm, 1)
            st.write_reg(insn.rn, base + inc, 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VCNT", "VCLZ", "VRBIT", "VABS", "VNEG"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        lanes = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nbits // ebits)
        out_v: List[z3.BitVecRef] = []
        for x in lanes:
            if op == "VCNT":
                cnt = z3.BitVecVal(0, 8)
                for bi in range(8):
                    cnt = cnt + z3.ZeroExt(7, z3.Extract(bi, bi, x))
                out_v.append(cnt)
            elif op == "VCLZ":
                out_v.append(_clz_bv(x, ebits))
            elif op == "VRBIT":
                out_v.append(_rbit_bv(x, 8))
            elif op == "VABS":
                out_v.append(z3.If(x < z3.BitVecVal(0, ebits), -x, x))
            else:
                out_v.append(-x)
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_v)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VSMAX", "VSMIN", "VUMAX", "VUMIN"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        a_l = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nbits // ebits)
        b_l = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nbits // ebits)
        out_m: List[z3.BitVecRef] = []
        for a, b in zip(a_l, b_l):
            if op == "VSMAX":
                cond = a > b
            elif op == "VSMIN":
                cond = a < b
            elif op == "VUMAX":
                cond = z3.UGT(a, b)
            else:
                cond = z3.ULT(a, b)
            out_m.append(z3.If(cond, a, b))
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_m)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VUSHL", "VSSHL"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        a_l = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nbits // ebits)
        b_l = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nbits // ebits)
        zero = z3.BitVecVal(0, ebits)
        eb_bv = z3.BitVecVal(ebits, ebits)
        max_sh = z3.BitVecVal(ebits - 1, ebits)
        out_s: List[z3.BitVecRef] = []
        for a, b in zip(a_l, b_l):
            s8 = z3.Extract(7, 0, b)
            sh = z3.SignExt(ebits - 8, s8) if ebits > 8 else s8
            neg_sh = -sh
            l_res = z3.If(z3.UGE(sh, eb_bv), zero, a << sh)
            if op == "VUSHL":
                r_res = z3.If(z3.UGE(neg_sh, eb_bv), zero, z3.LShR(a, neg_sh))
            else:
                r_clamped = z3.If(z3.UGE(neg_sh, eb_bv), max_sh, neg_sh)
                r_res = a >> r_clamped
            out_s.append(z3.If(sh < zero, r_res, l_res))
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_s)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("SDOT", "UDOT"):
        nlanes = 4 if insn.sf else 2
        nbits = nlanes * 32
        acc_l = _split_lanes(st.read_vreg(insn.rd, nbits), 32, nlanes)
        a_b = _split_lanes(st.read_vreg(insn.rn, nbits), 8, nlanes * 4)
        b_b = _split_lanes(st.read_vreg(insn.rm, nbits), 8, nlanes * 4)
        ext_fn = z3.SignExt if op == "SDOT" else z3.ZeroExt
        out_d: List[z3.BitVecRef] = []
        for e in range(nlanes):
            s_acc = acc_l[e]
            for k in range(4):
                s_acc = s_acc + ext_fn(24, a_b[e * 4 + k]) * ext_fn(24, b_b[e * 4 + k])
            out_d.append(s_acc)
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_d)))
        st.pc = next_pc
        return [("next", st)]

    return None


decode_ext_insn = decode_neon_ext
step_ext_insn = step_neon_ext
