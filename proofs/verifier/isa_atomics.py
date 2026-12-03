"""ARMv8 memory barriers (DMB/DSB/ISB), LDAR/STLR, and ARMv8.1 LSE atomics plugin."""

from __future__ import annotations

from typing import List, Optional, Tuple
import z3

from aarch64_decode import Insn
from aarch64_sem import BV64, SymState, bv32, check_mem_access
from obj_loader import FuncImage, Reloc

ATOMIC_EXT_OPS = frozenset({
    "DMB", "DSB", "ISB", "CLREX", "BTI", "HINT",
    "PACIASP", "AUTIASP", "XPACLRI",
    "LDAR", "STLR", "LDXR", "LDAXR", "STXR", "STLXR",
    "CAS", "SWP",
    "LDADD", "LDCLR", "LDEOR", "LDSET",
    "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN",
})

_HINT_NOP_WORDS = frozenset({
    0xD503203F,  # YIELD
    0xD503205F,  # WFE
    0xD503207F,  # WFI
    0xD503209F,  # SEV
    0xD50320BF,  # SEVL
    0xD503229F,  # CSDB
})

_PAC_KEY_A = z3.Function("mako_pac_key_a", BV64, BV64)

_LSE_OPCODES = {
    0: "LDADD",
    1: "LDCLR",
    2: "LDEOR",
    3: "LDSET",
    4: "LDSMAX",
    5: "LDSMIN",
    6: "LDUMAX",
    7: "LDUMIN",
    8: "SWP",
}


def decode_atomic_ext(w: int, pc: int) -> Optional[Insn]:
    """Decode DMB/DSB/ISB, LDAR/STLR, CAS*, SWP*, LDADD/CLR/EOR/SET/SMAX/SMIN/UMAX/UMIN*."""
    # Barriers: DMB, DSB, ISB
    b_masked = w & 0xFFFFF0FF
    if b_masked == 0xD50330BF:
        return Insn(op="DMB", imm=(w >> 8) & 0xF, raw=w)
    if b_masked == 0xD503309F:
        return Insn(op="DSB", imm=(w >> 8) & 0xF, raw=w)
    if b_masked == 0xD50330DF:
        return Insn(op="ISB", imm=(w >> 8) & 0xF, raw=w)
    if b_masked == 0xD503305F:
        return Insn(op="CLREX", imm=(w >> 8) & 0xF, raw=w)
    if (w & 0xFFFFFF3F) == 0xD503241F:
        return Insn(op="BTI", imm=(w >> 6) & 3, raw=w)
    if w == 0xD503233F:
        return Insn(op="PACIASP", raw=w)
    if w == 0xD50323BF:
        return Insn(op="AUTIASP", raw=w)
    if w == 0xD50320FF:
        return Insn(op="XPACLRI", raw=w)
    if w in _HINT_NOP_WORDS:
        return Insn(op="HINT", raw=w)

    # LDAR* / STLR* (B/H/W/X)
    if (w & 0x3FFFFC00) == 0x08DFFC00:
        sz = 1 << ((w >> 30) & 3)
        return Insn(
            op="LDAR", sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F, size=sz, raw=w,
        )
    if (w & 0x3FFFFC00) == 0x089FFC00:
        sz = 1 << ((w >> 30) & 3)
        return Insn(
            op="STLR", sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F, size=sz, raw=w,
        )

    # ARMv8.0 Exclusive loads & stores: LDXR / LDAXR / STXR / STLXR (B/H/W/X)
    if (w & 0x3FFF7C00) == 0x085F7C00:
        sz = 1 << ((w >> 30) & 3)
        op = "LDAXR" if ((w >> 15) & 1) else "LDXR"
        return Insn(op=op, sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F, size=sz, raw=w)
    if (w & 0x3FE07C00) == 0x08007C00:
        sz = 1 << ((w >> 30) & 3)
        op = "STLXR" if ((w >> 15) & 1) else "STXR"
        return Insn(
            op=op, sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, size=sz, raw=w,
        )

    # CAS / CASA / CASL / CASAL (B/H/W/X)
    if (w & 0x3FA07C00) == 0x08A07C00:
        sz = 1 << ((w >> 30) & 3)
        return Insn(
            op="CAS", sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F,
            rm=(w >> 16) & 0x1F, size=sz, raw=w,
        )

    # ARMv8.1 LSE atomic RMW: SWP*, LDADD*, LDCLR*, LDEOR*, LDSET*, LDSMAX/MIN*, LDUMAX/MIN*
    if (w & 0x3F200C00) == 0x38200000:
        op = _LSE_OPCODES.get((w >> 12) & 0xF)
        if op is not None:
            sz = 1 << ((w >> 30) & 3)
            return Insn(
                op=op, sf=1 if sz == 8 else 0, rt=w & 0x1F, rn=(w >> 5) & 0x1F,
                rm=(w >> 16) & 0x1F, size=sz, raw=w,
            )

    return None


def step_atomic_ext(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    obligations: List[Tuple[str, z3.BoolRef]],
) -> Optional[List[Tuple[str, SymState]]]:
    """Execute one barrier / acquire-release / LSE atomic instruction symbolically."""
    op = insn.op
    if op not in ATOMIC_EXT_OPS:
        return None
    next_pc = st.pc + 4

    if op in ("DMB", "DSB", "ISB", "CLREX", "BTI", "HINT", "XPACLRI"):
        st.pc = next_pc
        return [("next", st)]

    if op in ("PACIASP", "AUTIASP"):
        st.regs[30] = z3.simplify(st.regs[30] ^ _PAC_KEY_A(st.sp))
        st.pc = next_pc
        return [("next", st)]

    nb = insn.size
    nbits = nb * 8
    width = 64 if insn.sf else 32
    addr = st.read_reg(insn.rn, 1, sp_ok=True)

    if op in ("LDAR", "LDXR", "LDAXR"):
        check_mem_access(st, addr, nb, False, obligations, f"{op.lower()}_0x{st.pc:x}")
        raw_v = st.mem.load(addr, nb)
        res = z3.ZeroExt(width - nbits, raw_v) if nbits < width else raw_v
        st.write_reg(insn.rt, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("STXR", "STLXR"):
        check_mem_access(st, addr, nb, True, obligations, f"{op.lower()}_0x{st.pc:x}")
        val = st.read_reg(insn.rt, insn.sf)
        ok_st = st.clone()
        ok_st.mem = ok_st.mem.store(addr, z3.Extract(nbits - 1, 0, val), nb)
        ok_st.write_reg(insn.rm, bv32(0), 0)
        ok_st.pc = next_pc
        fail_st = st.clone()
        fail_st.write_reg(insn.rm, bv32(1), 0)
        fail_st.pc = next_pc
        return [("branch", ok_st), ("branch", fail_st)]

    if op == "STLR":
        check_mem_access(st, addr, nb, True, obligations, f"stlr_0x{st.pc:x}")
        val = st.read_reg(insn.rt, insn.sf)
        st.mem = st.mem.store(addr, z3.Extract(nbits - 1, 0, val), nb)
        st.pc = next_pc
        return [("next", st)]

    if op == "CAS":
        check_mem_access(st, addr, nb, True, obligations, f"cas_0x{st.pc:x}")
        old_raw = st.mem.load(addr, nb)
        cmp_v = z3.Extract(nbits - 1, 0, st.read_reg(insn.rm, insn.sf))
        new_v = z3.Extract(nbits - 1, 0, st.read_reg(insn.rt, insn.sf))
        updated = z3.If(old_raw == cmp_v, new_v, old_raw)
        st.mem = st.mem.store(addr, updated, nb)
        old_ext = z3.ZeroExt(width - nbits, old_raw) if nbits < width else old_raw
        st.write_reg(insn.rm, old_ext, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    # LSE atomic RMW: old = mem[addr]; mem[addr] = f(old, Rs); Rt = ZeroExt(old)
    check_mem_access(st, addr, nb, True, obligations, f"{op.lower()}_0x{st.pc:x}")
    old_raw = st.mem.load(addr, nb)
    arg_v = z3.Extract(nbits - 1, 0, st.read_reg(insn.rm, insn.sf))
    if op == "SWP":
        new_v = arg_v
    elif op == "LDADD":
        new_v = old_raw + arg_v
    elif op == "LDCLR":
        new_v = old_raw & ~arg_v
    elif op == "LDEOR":
        new_v = old_raw ^ arg_v
    elif op == "LDSET":
        new_v = old_raw | arg_v
    elif op == "LDSMAX":
        new_v = z3.If(old_raw > arg_v, old_raw, arg_v)
    elif op == "LDSMIN":
        new_v = z3.If(old_raw < arg_v, old_raw, arg_v)
    elif op == "LDUMAX":
        new_v = z3.If(z3.UGT(old_raw, arg_v), old_raw, arg_v)
    else:  # LDUMIN
        new_v = z3.If(z3.ULT(old_raw, arg_v), old_raw, arg_v)
    st.mem = st.mem.store(addr, new_v, nb)
    old_ext = z3.ZeroExt(width - nbits, old_raw) if nbits < width else old_raw
    st.write_reg(insn.rt, old_ext, insn.sf)
    st.pc = next_pc
    return [("next", st)]


decode_ext_insn = decode_atomic_ext
step_ext_insn = step_atomic_ext
