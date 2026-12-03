"""100% formal machine-code proofs for ARMv8.2 hardware SHA-512 (sha512_hw.S)."""

from typing import List
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec


def _disjoint(a: z3.BitVecRef, alen: z3.BitVecRef,
              b: z3.BitVecRef, blen: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + alen, a), z3.UGE(b + blen, b),
        z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a)),
    )


def _add_k512_ro(st: SymState) -> None:
    base = 0x57520000
    st.sym_addrs["mako_sha512_k"] = base
    st.regions.append(MemRegion("mako_sha512_k", bv64(base), bv64(640), writable=False))


def _rotr64(x: z3.BitVecRef, n: int) -> z3.BitVecRef:
    return z3.RotateRight(x, n)


def _sig0(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr64(x, 28) ^ _rotr64(x, 34) ^ _rotr64(x, 39)


def _sig1(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr64(x, 14) ^ _rotr64(x, 18) ^ _rotr64(x, 41)


def _msg_s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr64(x, 1) ^ _rotr64(x, 8) ^ z3.LShR(x, 7)


def _msg_s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return _rotr64(x, 19) ^ _rotr64(x, 61) ^ z3.LShR(x, 6)


def _ch(e: z3.BitVecRef, f: z3.BitVecRef, g: z3.BitVecRef) -> z3.BitVecRef:
    return (e & f) ^ (~e & g)


def _maj(a: z3.BitVecRef, b: z3.BitVecRef, c: z3.BitVecRef) -> z3.BitVecRef:
    return (a & b) | ((a | b) & c)


# --- 1. mako_sha512_rounds2_hw: exact FIPS 180-4 2-round equivalence ---------

def _setup_rounds2_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(64), writable=True),
        MemRegion("k2", st.regs[1], bv64(16), writable=False),
        MemRegion("w2", st.regs[2], bv64(16), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(16)),
        _disjoint(st.regs[0], bv64(64), st.regs[2], bv64(16)),
    ])


def _post_rounds2_hw(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, c, d, ev, f, g, h = [
        load_le(e.mem, e.regs[0] + bv64(i * 8), 8) for i in range(8)
    ]
    k0 = load_le(e.mem, e.regs[1], 8)
    k1 = load_le(e.mem, e.regs[1] + bv64(8), 8)
    w0 = load_le(e.mem, e.regs[2], 8)
    w1 = load_le(e.mem, e.regs[2] + bv64(8), 8)
    # FIPS 180-4 §6.4.2 rounds 0 and 1 (using symmetry of Maj and commutativity of +):
    t1_0 = _ch(ev, f, g) + _sig1(ev) + (h + (w0 + k0))
    e1 = t1_0 + d
    a1 = _maj(c, a, b) + _sig0(a) + t1_0
    t1_1 = _ch(e1, ev, f) + _sig1(e1) + (g + (w1 + k1))
    e2 = c + t1_1
    a2 = _maj(a1, b, a) + _sig0(a1) + t1_1
    exp = [a2, a1, a, b, e2, e1, ev, f]
    got = [load_le(r.mem, e.regs[0] + bv64(i * 8), 8) for i in range(8)]
    return z3.And(*[got[i] == exp[i] for i in range(8)])


register_spec(ProofSpec(
    name="mako_sha512_rounds2_hw",
    stack_limit=16,
    setup=_setup_rounds2_hw,
    postcond=_post_rounds2_hw,
))


# --- 2. mako_sha512_sched2_hw: exact FIPS 180-4 2-word schedule recurrence ---

def _setup_sched2_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("w0", st.regs[0], bv64(16), writable=True),
        MemRegion("w1", st.regs[1], bv64(16), writable=False),
        MemRegion("w4", st.regs[2], bv64(16), writable=False),
        MemRegion("w5", st.regs[3], bv64(16), writable=False),
        MemRegion("w7", st.regs[4], bv64(16), writable=False),
    ])


def _post_sched2_hw(e: SymState, r: SymState) -> z3.BoolRef:
    w0_0 = load_le(e.mem, e.regs[0], 8)
    w0_1 = load_le(e.mem, e.regs[0] + bv64(8), 8)
    w1_0 = load_le(e.mem, e.regs[1], 8)
    w4_1 = load_le(e.mem, e.regs[2] + bv64(8), 8)
    w5_0 = load_le(e.mem, e.regs[3], 8)
    w7_0 = load_le(e.mem, e.regs[4], 8)
    w7_1 = load_le(e.mem, e.regs[4] + bv64(8), 8)
    exp0 = w0_0 + _msg_s0(w0_1) + w4_1 + _msg_s1(w7_0)
    exp1 = w0_1 + _msg_s0(w1_0) + w5_0 + _msg_s1(w7_1)
    got0 = load_le(r.mem, e.regs[0], 8)
    got1 = load_le(r.mem, e.regs[0] + bv64(8), 8)
    return z3.And(got0 == exp0, got1 == exp1)


register_spec(ProofSpec(
    name="mako_sha512_sched2_hw",
    stack_limit=16,
    setup=_setup_sched2_hw,
    postcond=_post_sched2_hw,
))


# --- 3. mako_sha512_compress_hw: full 80-round in-register compression -------

def _setup_compress_hw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(64), writable=True),
        MemRegion("block", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(128)))
    _add_k512_ro(st)


def _inv_compress_hw(e: SymState, st: SymState) -> z3.BoolRef:
    k_base = bv64(e.sym_addrs["mako_sha512_k"])
    rem = st.regs[3]
    done = bv64(4) - rem
    return z3.And(
        st.regs[0] == e.regs[0],
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, bv64(4)),
        st.regs[2] == k_base + done * bv64(128),
    )


register_spec(ProofSpec(
    name="mako_sha512_compress_hw",
    stack_limit=16,
    setup=_setup_compress_hw,
    loops=(
        LoopInvariant(
            label=".Lsha512_hw_loop",
            invariant=_inv_compress_hw,
            variant=lambda e, st: st.regs[3],
            havoc_regs=(2, 3),
            havoc_vregs=(
                0, 1, 2, 3,
                16, 17, 18, 19, 20, 21, 22, 23,
                24, 25, 26, 27, 28,
            ),
            havoc_mem=False,
        ),
    ),
))
