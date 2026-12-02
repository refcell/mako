"""100% formal machine-code proofs for src/utilities/fmt/hex.S (incl. inductive loop proof)."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec


def _setup_hex64(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[1], bv64(16), writable=True))


def _hex_digit_spec(nib: z3.BitVecRef) -> z3.BitVecRef:
    n8 = z3.ZeroExt(4, nib)
    return z3.If(
        z3.ULT(n8, z3.BitVecVal(10, 8)),
        n8 + z3.BitVecVal(48, 8),
        n8 + z3.BitVecVal(87, 8),
    )


def _post_hex64(e: SymState, r: SymState) -> z3.BoolRef:
    val = e.regs[0]
    dst = e.regs[1]
    eqs = [r.regs[0] == bv64(16)]
    for i in range(16):
        hi = 63 - i * 4
        lo = 60 - i * 4
        nib = z3.Extract(hi, lo, val)
        eqs.append(load_le(r.mem, dst + bv64(i), 1) == _hex_digit_spec(nib))
    return z3.And(*eqs)


def _setup_cstrlen(st: SymState) -> None:
    st.regions.append(MemRegion("s", st.regs[0], st.regs[1], writable=False))


def _cstrlen_inv(e: SymState, st: SymState) -> z3.BoolRef:
    # Loop invariant for arbitrary max_len in [0, 2^64-1]:
    # x0 == s, x1 == max_len, x2 <= max_len, mem unchanged.
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULE(st.regs[2], e.regs[1]),
        st.mem.eq_mem(e.mem),
    )


def _cstrlen_var(e: SymState, st: SymState) -> z3.BitVecRef:
    # Strictly decreasing nonnegative ranking function proving guaranteed termination!
    return e.regs[1] - st.regs[2]


def _post_cstrlen(e: SymState, r: SymState) -> z3.BoolRef:
    length = r.regs[0]
    max_len = e.regs[1]
    return z3.And(
        z3.ULE(length, max_len),
        z3.Implies(
            z3.ULT(length, max_len),
            load_le(e.mem, e.regs[0] + length, 1) == z3.BitVecVal(0, 8),
        ),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_hex_encode_u64",
    setup=_setup_hex64,
    postcond=_post_hex64,
))

register_spec(ProofSpec(
    name="mako_cstr_len_bounded",
    setup=_setup_cstrlen,
    loops=(
        LoopInvariant(
            label=".Lcstrlen_loop",
            invariant=_cstrlen_inv,
            variant=_cstrlen_var,
            havoc_regs=(2, 3),
        ),
    ),
    postcond=_post_cstrlen,
))
