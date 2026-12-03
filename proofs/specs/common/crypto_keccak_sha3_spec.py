"""100% formal machine-code proofs for ARMv8.2 SHA3 Keccak-f[1600] (keccak_sha3.S)."""

from typing import List
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec


def _add_rc_ro(st: SymState) -> None:
    base = 0x57000000
    st.sym_addrs["mako_keccak_rc"] = base
    st.regions.append(MemRegion("mako_keccak_rc", bv64(base), bv64(192), writable=False))


def _saved_d8_15_gprs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(*[
        st.regs[6 + i] == z3.Extract(63, 0, e.vregs[8 + i])
        for i in range(8)
    ])


def _keccak_round_math(a: List[z3.BitVecRef], rc: z3.BitVecRef) -> List[z3.BitVecRef]:
    c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    d = [c[(x + 4) % 5] ^ z3.RotateLeft(c[(x + 1) % 5], 1) for x in range(5)]
    b = [a[i] ^ d[i % 5] for i in range(25)]
    rp = [b[0]] + [None] * 24
    x, y = 1, 0
    for t in range(24):
        rot = ((t + 1) * (t + 2) // 2) % 64
        nx, ny = y, (2 * x + 3 * y) % 5
        rp[nx + 5 * ny] = z3.RotateLeft(b[x + 5 * y], rot)
        x, y = nx, ny
    out: List[z3.BitVecRef] = []
    for yy in range(5):
        row = rp[5 * yy : 5 * yy + 5]
        for xx in range(5):
            val = row[xx] ^ ((~row[(xx + 1) % 5]) & row[(xx + 2) % 5])
            if xx == 0 and yy == 0:
                val = val ^ rc
            out.append(val)
    return out


# --- 1. mako_keccak_round_sha3: exact FIPS 202 bit-vector equivalence --------

def _setup_round_sha3(st: SymState) -> None:
    st.regions.append(MemRegion("state", st.regs[0], bv64(200), writable=True))


def _post_round_sha3(e: SymState, r: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[0] + bv64(i * 8), 8) for i in range(25)]
    out = [load_le(r.mem, e.regs[0] + bv64(i * 8), 8) for i in range(25)]
    exp = _keccak_round_math(a, e.regs[1])
    return z3.And(*[out[i] == exp[i] for i in range(25)])


register_spec(ProofSpec(
    name="mako_keccak_round_sha3",
    stack_limit=16,
    setup=_setup_round_sha3,
    postcond=_post_round_sha3,
))


# --- 2. mako_keccak_f1600_sha3: 24-round in-register SHA3 permutation --------

def _setup_f1600_sha3(st: SymState) -> None:
    st.regions.append(MemRegion("state", st.regs[0], bv64(200), writable=True))
    _add_rc_ro(st)


def _inv_f1600_sha3(e: SymState, st: SymState) -> z3.BoolRef:
    rc_base = bv64(e.sym_addrs["mako_keccak_rc"])
    rem = st.regs[2]
    done = bv64(24) - rem
    return z3.And(
        st.regs[0] == e.regs[0],
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, bv64(24)),
        st.regs[1] == rc_base + done * bv64(8),
        _saved_d8_15_gprs(e, st),
    )


register_spec(ProofSpec(
    name="mako_keccak_f1600_sha3",
    stack_limit=16,
    setup=_setup_f1600_sha3,
    loops=(
        LoopInvariant(
            label=".Lksha3_loop",
            invariant=_inv_f1600_sha3,
            variant=lambda e, st: st.regs[2],
            havoc_regs=(1, 2, 6, 7, 8, 9, 10, 11, 12, 13),
            havoc_vregs=tuple(range(32)),
        ),
    ),
))


# --- 3. mako_keccak_f1600_2x_sha3: 2-way parallel SHA3 permutation -----------

def _setup_f1600_2x_sha3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state_a", st.regs[0], bv64(200), writable=True),
        MemRegion("state_b", st.regs[1], bv64(200), writable=True),
    ])
    _add_rc_ro(st)


def _inv_f1600_2x_sha3(e: SymState, st: SymState) -> z3.BoolRef:
    rc_base = bv64(e.sym_addrs["mako_keccak_rc"])
    rem = st.regs[3]
    done = bv64(24) - rem
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, bv64(24)),
        st.regs[2] == rc_base + done * bv64(8),
        _saved_d8_15_gprs(e, st),
    )


register_spec(ProofSpec(
    name="mako_keccak_f1600_2x_sha3",
    stack_limit=16,
    setup=_setup_f1600_2x_sha3,
    loops=(
        LoopInvariant(
            label=".Lksha3_2x_loop",
            invariant=_inv_f1600_2x_sha3,
            variant=lambda e, st: st.regs[3],
            havoc_regs=(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13),
            havoc_vregs=tuple(range(32)),
        ),
    ),
))
