"""100% formal machine-code proofs for src/execution/evm/jumpdest.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec

MAKO_OK = 0
MAKO_ERR_BOUNDS = -4


def _bit_at(mem, bitmap: z3.BitVecRef, idx: z3.BitVecRef) -> z3.BitVecRef:
    byte_v = load_le(mem, bitmap + z3.LShR(idx, bv64(3)), 1)
    shift = z3.Extract(7, 0, idx & bv64(7))
    return z3.LShR(byte_v, shift) & z3.BitVecVal(1, 8)


# --- 1. mako_evm_analyze_jumpdests ---

def _setup_analyze_jd(st: SymState) -> None:
    st.regions.append(MemRegion("code", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("bitmap", st.regs[2], st.regs[3], writable=True))
    st.sym_addrs["k_pc"] = z3.BitVec("jd_k_pc", 64)


def _pre_analyze_jd(st: SymState) -> z3.BoolRef:
    code, code_len, bmp, bmp_cap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    return z3.Or(z3.ULE(code + code_len, bmp), z3.ULE(bmp + bmp_cap, code))


def _inv_jd_zero(e: SymState, st: SymState) -> z3.BoolRef:
    code, code_len, bmp, bmp_cap = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k_pc = e.sym_addrs["k_pc"]
    bmp_bytes = z3.LShR(code_len + bv64(7), bv64(3))
    k_byte = z3.LShR(k_pc, bv64(3))
    return z3.And(
        st.regs[0] == code,
        st.regs[1] == code_len,
        st.regs[2] == bmp,
        st.regs[3] == bmp_cap,
        code_len != bv64(0),
        z3.UGE(code_len + bv64(7), code_len),
        st.regs[4] == bmp_bytes,
        z3.ULE(bmp_bytes, bmp_cap),
        z3.ULE(st.regs[5], bmp_bytes),
        z3.Implies(
            z3.ULT(k_byte, st.regs[5]),
            load_le(st.mem, bmp + k_byte, 1) == z3.BitVecVal(0, 8),
        ),
        z3.Implies(
            z3.ULT(k_pc, code_len),
            load_le(st.mem, code + k_pc, 1) == load_le(e.mem, code + k_pc, 1),
        ),
    )


def _inv_jd_scan(e: SymState, st: SymState) -> z3.BoolRef:
    code, code_len, bmp, bmp_cap = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k_pc = e.sym_addrs["k_pc"]
    bmp_bytes = z3.LShR(code_len + bv64(7), bv64(3))
    bit_k = _bit_at(st.mem, bmp, k_pc)
    return z3.And(
        st.regs[0] == code,
        st.regs[1] == code_len,
        st.regs[2] == bmp,
        st.regs[3] == bmp_cap,
        code_len != bv64(0),
        z3.UGE(code_len + bv64(7), code_len),
        st.regs[4] == bmp_bytes,
        z3.ULE(bmp_bytes, bmp_cap),
        z3.ULT(st.regs[5], code_len),
        # No future PC (including skipped PUSH1..PUSH32 immediates) has its bit set.
        z3.Implies(
            z3.And(z3.UGE(k_pc, st.regs[5]), z3.ULT(k_pc, code_len)),
            bit_k == z3.BitVecVal(0, 8),
        ),
        # Soundness: every set bit in [0, code_len) corresponds to an actual 0x5B opcode.
        z3.Implies(
            z3.And(z3.ULT(k_pc, code_len), bit_k == z3.BitVecVal(1, 8)),
            load_le(e.mem, code + k_pc, 1) == z3.BitVecVal(0x5B, 8),
        ),
        # Code buffer is never mutated.
        z3.Implies(
            z3.ULT(k_pc, code_len),
            load_le(st.mem, code + k_pc, 1) == load_le(e.mem, code + k_pc, 1),
        ),
    )


def _post_analyze_jd(e: SymState, r: SymState) -> z3.BoolRef:
    code, code_len, bmp, bmp_cap = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k_pc = e.sym_addrs["k_pc"]
    add_ovf = z3.ULT(code_len + bv64(7), code_len)
    bmp_bytes = z3.LShR(code_len + bv64(7), bv64(3))
    bad = z3.And(code_len != bv64(0), z3.Or(add_ovf, z3.ULT(bmp_cap, bmp_bytes)))
    bit_k = _bit_at(r.mem, bmp, k_pc)
    return z3.If(
        bad,
        z3.And(r.regs[0] == bv64(MAKO_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            z3.Implies(
                z3.And(z3.ULT(k_pc, code_len), bit_k == z3.BitVecVal(1, 8)),
                load_le(e.mem, code + k_pc, 1) == z3.BitVecVal(0x5B, 8),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_analyze_jumpdests",
    setup=_setup_analyze_jd,
    precond=_pre_analyze_jd,
    loops=(
        LoopInvariant(
            label=".Ljd_zero_loop",
            invariant=_inv_jd_zero,
            variant=lambda e, st: st.regs[4] - st.regs[5],
            havoc_regs=(5,),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ljd_scan_loop",
            invariant=_inv_jd_scan,
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 10),
            havoc_mem=True,
        ),
    ),
    postcond=_post_analyze_jd,
))


# --- 2. mako_evm_is_valid_jumpdest ---

def _setup_is_valid_jd(st: SymState) -> None:
    code_len = st.regs[1]
    bmp_bytes = z3.If(
        code_len == bv64(0),
        bv64(0),
        z3.LShR(code_len + bv64(7), bv64(3)),
    )
    st.regions.append(MemRegion("bitmap", st.regs[0], bmp_bytes, writable=False))


def _pre_is_valid_jd(st: SymState) -> z3.BoolRef:
    code_len = st.regs[1]
    return z3.Implies(code_len != bv64(0), z3.UGE(code_len + bv64(7), code_len))


def _post_is_valid_jd(e: SymState, r: SymState) -> z3.BoolRef:
    bmp, code_len, pc = e.regs[0], e.regs[1], e.regs[2]
    in_bounds = z3.ULT(pc, code_len)
    bit_v = z3.ZeroExt(56, _bit_at(e.mem, bmp, pc))
    expected = z3.If(in_bounds, bit_v, bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_is_valid_jumpdest",
    setup=_setup_is_valid_jd,
    precond=_pre_is_valid_jd,
    postcond=_post_is_valid_jd,
))
