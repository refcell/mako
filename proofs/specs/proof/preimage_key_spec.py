"""100% formal machine-code proofs for src/proof/preimage/key.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, load_u256_le, register_spec


def _valid_key_type(kt: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.UGE(kt, bv64(1)), z3.ULE(kt, bv64(6)))


def _setup_key_encode(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("digest", st.regs[1], bv64(32), writable=False))


def _post_key_encode(e: SymState, r: SymState) -> z3.BoolRef:
    dst, dig, kt = e.regs[0], e.regs[1], e.regs[2]
    ok_bytes = [load_le(r.mem, dst, 1) == z3.Extract(7, 0, kt)] + [
        load_le(r.mem, dst + bv64(i), 1) == load_le(e.mem, dig + bv64(i), 1)
        for i in range(1, 32)
    ]
    return z3.If(
        _valid_key_type(kt),
        z3.And(r.regs[0] == bv64(0), *ok_bytes),
        z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem)),
    )


def _setup_key_local(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _post_key_local(e: SymState, r: SymState) -> z3.BoolRef:
    dst, ident = e.regs[0], e.regs[1]
    checks = [load_le(r.mem, dst, 1) == z3.BitVecVal(1, 8)]
    for i in range(1, 24):
        checks.append(load_le(r.mem, dst + bv64(i), 1) == z3.BitVecVal(0, 8))
    for i in range(8):
        shift = (7 - i) * 8
        checks.append(
            load_le(r.mem, dst + bv64(24 + i), 1) == z3.Extract(shift + 7, shift, ident)
        )
    return z3.And(*checks)


def _setup_key_one(st: SymState) -> None:
    st.regions.append(MemRegion("key", st.regs[0], bv64(32), writable=False))


def _post_key_type(e: SymState, r: SymState) -> z3.BoolRef:
    b0 = z3.ZeroExt(56, load_le(e.mem, e.regs[0], 1))
    return z3.And(
        r.regs[0] == z3.If(_valid_key_type(b0), b0, bv64(-1)),
        r.mem.eq_mem(e.mem),
    )


def _setup_key_eq(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))
    st.regions.append(MemRegion("b", st.regs[1], bv64(32), writable=False))


def _post_key_eq(e: SymState, r: SymState) -> z3.BoolRef:
    eq_all = z3.And(
        *[
            load_le(e.mem, e.regs[0] + bv64(i), 1) == load_le(e.mem, e.regs[1] + bv64(i), 1)
            for i in range(32)
        ]
    )
    return z3.And(
        r.regs[0] == z3.If(eq_all, bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    )


def _setup_key_to_u256(st: SymState) -> None:
    st.regions.append(MemRegion("out_u256", st.regs[0], bv64(32), writable=True))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))


def _post_key_to_u256(e: SymState, r: SymState) -> z3.BoolRef:
    out_p, key_p = e.regs[0], e.regs[1]
    b0 = z3.ZeroExt(56, load_le(e.mem, key_p, 1))
    be_bytes = [z3.BitVecVal(0, 8)] + [load_le(e.mem, key_p + bv64(i), 1) for i in range(1, 32)]
    expected_u256 = z3.Concat(*be_bytes)
    return z3.If(
        _valid_key_type(b0),
        z3.And(r.regs[0] == bv64(0), load_u256_le(r.mem, out_p) == expected_u256),
        z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_preimage_key_encode",
    setup=_setup_key_encode,
    postcond=_post_key_encode,
))

register_spec(ProofSpec(
    name="mako_preimage_key_local",
    setup=_setup_key_local,
    postcond=_post_key_local,
))

register_spec(ProofSpec(
    name="mako_preimage_key_type",
    setup=_setup_key_one,
    postcond=_post_key_type,
))

register_spec(ProofSpec(
    name="mako_preimage_key_eq",
    setup=_setup_key_eq,
    postcond=_post_key_eq,
))

register_spec(ProofSpec(
    name="mako_preimage_key_to_u256",
    setup=_setup_key_to_u256,
    postcond=_post_key_to_u256,
))
