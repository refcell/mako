"""ARMv8.1/v8.4/v8.5 flag manipulation & 128-bit pair atomics ISA plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import SymState, bv32, check_mem_access
from obj_loader import FuncImage, Reloc

V85_EXT_OPS = frozenset({
    "CFINV", "SETF8", "SETF16", "RMIF", "AXFLAG", "XAFLAG",
    "CASP", "LDXP", "LDAXP", "STXP", "STLXP",
})


def decode_v85_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode ARMv8.4/v8.5 flag ops and ARMv8.0/v8.1 pair atomics (CASP/LDXP/STXP)."""
    if w == 0xD500401F:
        return Insn(op="CFINV", raw=w)
    if w == 0xD500405F:
        return Insn(op="AXFLAG", raw=w)
    if w == 0xD500403F:
        return Insn(op="XAFLAG", raw=w)
    if (w & 0xFFFFFC1F) == 0x3A00080D:
        return Insn(op="SETF8", rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFFFFC1F) == 0x3A00480D:
        return Insn(op="SETF16", rn=(w >> 5) & 0x1F, raw=w)
    if (w & 0xFFE07C10) == 0xBA000400:
        return Insn(
            op="RMIF", rn=(w >> 5) & 0x1F, imm=(w >> 15) & 0x3F,
            extra=(w & 0xF), raw=w,
        )
    # CASP / CASPA / CASPL / CASPAL (64-bit pair or 32-bit pair)
    if (w & 0xBFA07C00) == 0x08207C00:
        sz = (w >> 30) & 1
        rs = (w >> 16) & 0x1F
        rt = w & 0x1F
        if (rs & 1) == 0 and (rt & 1) == 0:
            return Insn(
                op="CASP", sf=sz, size=(8 if sz else 4),
                rm=rs, rn=(w >> 5) & 0x1F, rt=rt, raw=w,
            )
    # LDXP / LDAXP
    if (w & 0xBFFF0000) == 0x887F0000:
        sz = (w >> 30) & 1
        acq = (w >> 15) & 1
        return Insn(
            op="LDAXP" if acq else "LDXP", sf=sz, size=(8 if sz else 4),
            rt=w & 0x1F, rt2=(w >> 10) & 0x1F, rn=(w >> 5) & 0x1F, raw=w,
        )
    # STXP / STLXP
    if (w & 0xBFE00000) == 0x88200000:
        sz = (w >> 30) & 1
        rel = (w >> 15) & 1
        return Insn(
            op="STLXP" if rel else "STXP", sf=sz, size=(8 if sz else 4),
            rm=(w >> 16) & 0x1F, rt2=(w >> 10) & 0x1F,
            rn=(w >> 5) & 0x1F, rt=w & 0x1F, raw=w,
        )
    return None


def step_v85_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one ARMv8.4/v8.5 flag or pair-atomic instruction symbolically."""
    op = insn.op
    if op not in V85_EXT_OPS:
        return None
    next_pc = st.pc + 4

    if op == "CFINV":
        st.c = z3.simplify(z3.Not(st.c))
        st.pc = next_pc
        return [("next", st)]

    if op == "AXFLAG":
        z_new = z3.simplify(z3.Or(st.z, st.v))
        c_new = z3.simplify(z3.And(st.c, z3.Not(st.v)))
        st.n = z3.BoolVal(False)
        st.z = z_new
        st.c = c_new
        st.v = z3.BoolVal(False)
        st.pc = next_pc
        return [("next", st)]

    if op == "XAFLAG":
        n_new = z3.simplify(z3.And(z3.Not(st.c), z3.Not(st.z)))
        z_new = z3.simplify(z3.And(st.z, st.c))
        c_new = z3.simplify(z3.Or(st.c, st.z))
        v_new = z3.simplify(z3.And(z3.Not(st.c), st.z))
        st.n, st.z, st.c, st.v = n_new, z_new, c_new, v_new
        st.pc = next_pc
        return [("next", st)]

    if op in ("SETF8", "SETF16"):
        val = st.read_reg(insn.rn, 0)
        hi = 7 if op == "SETF8" else 15
        low = z3.Extract(hi, 0, val)
        msb = z3.Extract(hi, hi, val)
        above = z3.Extract(hi + 1, hi + 1, val)
        st.n = z3.simplify(msb == z3.BitVecVal(1, 1))
        st.z = z3.simplify(low == z3.BitVecVal(0, hi + 1))
        st.v = z3.simplify(above != msb)
        st.pc = next_pc
        return [("next", st)]

    if op == "RMIF":
        val = st.read_reg(insn.rn, 1)
        rot = z3.RotateRight(val, insn.imm)
        mask = insn.extra
        if mask & 8:
            st.n = z3.simplify(z3.Extract(3, 3, rot) == z3.BitVecVal(1, 1))
        if mask & 4:
            st.z = z3.simplify(z3.Extract(2, 2, rot) == z3.BitVecVal(1, 1))
        if mask & 2:
            st.c = z3.simplify(z3.Extract(1, 1, rot) == z3.BitVecVal(1, 1))
        if mask & 1:
            st.v = z3.simplify(z3.Extract(0, 0, rot) == z3.BitVecVal(1, 1))
        st.pc = next_pc
        return [("next", st)]

    nb = insn.size
    addr = st.read_reg(insn.rn, 1, sp_ok=True)
    addr2 = z3.simplify(addr + nb)

    if op in ("LDXP", "LDAXP"):
        check_mem_access(st, addr, nb * 2, False, obligations, f"{op.lower()}_0x{st.pc:x}")
        v0 = st.mem.load(addr, nb)
        v1 = st.mem.load(addr2, nb)
        st.write_reg(insn.rt, v0, insn.sf)
        st.write_reg(insn.rt2, v1, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("STXP", "STLXP"):
        check_mem_access(st, addr, nb * 2, True, obligations, f"{op.lower()}_0x{st.pc:x}")
        v0 = st.read_reg(insn.rt, insn.sf)
        v1 = st.read_reg(insn.rt2, insn.sf)
        ok_st = st.clone()
        ok_st.mem = ok_st.mem.store(addr, v0, nb).store(addr2, v1, nb)
        ok_st.write_reg(insn.rm, bv32(0), 0)
        ok_st.pc = next_pc
        fail_st = st.clone()
        fail_st.write_reg(insn.rm, bv32(1), 0)
        fail_st.pc = next_pc
        return [("branch", ok_st), ("branch", fail_st)]

    # CASP / CASPA / CASPL / CASPAL
    check_mem_access(st, addr, nb * 2, True, obligations, f"casp_0x{st.pc:x}")
    old0 = st.mem.load(addr, nb)
    old1 = st.mem.load(addr2, nb)
    cmp0 = st.read_reg(insn.rm, insn.sf)
    cmp1 = st.read_reg(insn.rm + 1, insn.sf)
    new0 = st.read_reg(insn.rt, insn.sf)
    new1 = st.read_reg(insn.rt + 1, insn.sf)
    eq = z3.And(old0 == cmp0, old1 == cmp1)
    st.mem = st.mem.store(addr, z3.If(eq, new0, old0), nb)
    st.mem = st.mem.store(addr2, z3.If(eq, new1, old1), nb)
    st.write_reg(insn.rm, old0, insn.sf)
    st.write_reg(insn.rm + 1, old1, insn.sf)
    st.pc = next_pc
    return [("next", st)]


decode_ext_insn = decode_v85_ext
step_ext_insn = step_v85_ext
