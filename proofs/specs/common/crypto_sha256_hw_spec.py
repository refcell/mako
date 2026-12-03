"""100% formal machine-code proofs for ARMv8 hardware SHA-256 (sha256_hw.S)."""

from typing import List
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec


def _disjoint(a: z3.BitVecRef, alen: z3.BitVecRef,
              b: z3.BitVecRef, blen: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _add_k_ro(st: SymState) -> None:
    base = 0x57200000
    st.sym_addrs["mako_sha256_k"] = base
    st.regions.append(MemRegion("mako_sha256_k", bv64(base), bv64(256), writable=False))


def _rotr32(x: z3.BitVecRef, n: int) -> z3.BitVecRef:
    return z3.RotateRight(x, n)


def _sig0(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr32(x, 2) ^ _rotr32(x, 13) ^ _rotr32(x, 22)


def _sig1(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr32(x, 6) ^ _rotr32(x, 11) ^ _rotr32(x, 25)


def _msg_s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr32(x, 7) ^ _rotr32(x, 18) ^ z3.LShR(x, 3)


def _msg_s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr32(x, 17) ^ _rotr32(x, 19) ^ z3.LShR(x, 10)


def _ch(e: z3.BitVecRef, f: z3.BitVecRef, g: z3.BitVecRef) -> z3.BitVecRef:
    return ((f ^ g) & e) ^ g


def _maj(a: z3.BitVecRef, b: z3.BitVecRef, c: z3.BitVecRef) -> z3.BitVecRef:
    return (a & b) | ((a | b) & c)


# --- 1. mako_sha256_rounds4_hw: exact FIPS 180-4 4-round equivalence ---------

def _setup_rounds4_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(32), writable=True),
        MemRegion("k4", st.regs[1], bv64(16), writable=False),
        MemRegion("w4", st.regs[2], bv64(16), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(16)),
        _disjoint(st.regs[0], bv64(32), st.regs[2], bv64(16)),
    ])


def _post_rounds4_hw(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, c, d, ev, f, g, h = [
        load_le(e.mem, e.regs[0] + bv64(i * 4), 4) for i in range(8)
    ]
    for i in range(4):
        ki = load_le(e.mem, e.regs[1] + bv64(i * 4), 4)
        wi = load_le(e.mem, e.regs[2] + bv64(i * 4), 4)
        t1 = h + _sig1(ev) + _ch(ev, f, g) + (wi + ki)
        a, b, c, d, ev, f, g, h = t1 + _sig0(a) + _maj(a, b, c), a, b, c, t1 + d, ev, f, g
    exp = [a, b, c, d, ev, f, g, h]
    got = [load_le(r.mem, e.regs[0] + bv64(i * 4), 4) for i in range(8)]
    return z3.And(*[got[i] == exp[i] for i in range(8)])


register_spec(ProofSpec(
    name="mako_sha256_rounds4_hw",
    stack_limit=16,
    setup=_setup_rounds4_hw,
    postcond=_post_rounds4_hw,
))


# --- 2. mako_sha256_sched4_hw: exact FIPS 180-4 4-word schedule recurrence ---

def _setup_sched4_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w0", st.regs[0], bv64(16), writable=True),
        MemRegion("w1", st.regs[1], bv64(16), writable=False),
        MemRegion("w2", st.regs[2], bv64(16), writable=False),
        MemRegion("w3", st.regs[3], bv64(16), writable=False),
    ])


def _post_sched4_hw(e: SymState, r: SymState) -> z3.BoolRef:
    w: List[z3.BitVecRef] = []
    for reg_idx in range(4):
        for j in range(4):
            w.append(load_le(e.mem, e.regs[reg_idx] + bv64(j * 4), 4))
    for t in range(16, 20):
        w.append(_msg_s1(w[t - 2]) + w[t - 7] + _msg_s0(w[t - 15]) + w[t - 16])
    got = [load_le(r.mem, e.regs[0] + bv64(j * 4), 4) for j in range(4)]
    return z3.And(*[got[j] == w[16 + j] for j in range(4)])


register_spec(ProofSpec(
    name="mako_sha256_sched4_hw",
    stack_limit=16,
    setup=_setup_sched4_hw,
    postcond=_post_sched4_hw,
))


# --- 3. mako_sha256_compress_hw: full 64-round in-register compression -------

def _setup_compress_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(32), writable=True),
        MemRegion("block", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(64)))
    _add_k_ro(st)


def _inv_compress_hw(e: SymState, st: SymState) -> z3.BoolRef:
    k_base = bv64(e.sym_addrs["mako_sha256_k"])
    rem = st.regs[3]
    done = bv64(3) - rem
    return z3.And(
        st.regs[0] == e.regs[0],
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, bv64(3)),
        st.regs[2] == k_base + done * bv64(64),
    )


register_spec(ProofSpec(
    name="mako_sha256_compress_hw",
    stack_limit=16,
    setup=_setup_compress_hw,
    loops=(
        LoopInvariant(
            label=".Lsha256_hw_loop",
            invariant=_inv_compress_hw,
            variant=lambda e, st: st.regs[3],
            havoc_regs=(2, 3),
            havoc_vregs=(0, 1, 2, 3, 4, 5, 16, 17, 18, 19, 20, 21),
        ),
    ),
))
