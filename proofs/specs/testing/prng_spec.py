"""100% formal machine-code proofs for src/testing/prng.S (SplitMix64 + xoshiro256**)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec


def _splitmix64_spec(s: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BitVecRef]:
    s1 = s + bv64(0x9E3779B97F4A7C15)
    z = (s1 ^ z3.LShR(s1, bv64(30))) * bv64(0xBF58476D1CE4E5B9)
    z = (z ^ z3.LShR(z, bv64(27))) * bv64(0x94D049BB133111EB)
    out = z ^ z3.LShR(z, bv64(31))
    return s1, out


def _setup_splitmix(st: SymState) -> None:
    st.regions.append(MemRegion("state", st.regs[0], bv64(8), writable=True))


def _post_splitmix(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = load_le(e.mem, e.regs[0], 8)
    s1_exp, out_exp = _splitmix64_spec(s0)
    s1_got = load_le(r.mem, e.regs[0], 8)
    return z3.And(s1_got == s1_exp, r.regs[0] == out_exp)


def _setup_prng_state(st: SymState) -> None:
    st.regions.append(MemRegion("prng", st.regs[0], bv64(32), writable=True))


_SM_NEXT = z3.Function("splitmix64_next", z3.BitVecSort(64), z3.BitVecSort(64))
_SM_OUT = z3.Function("splitmix64_out", z3.BitVecSort(64), z3.BitVecSort(64))


def _seed_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    """Compositional contract for calling already-proved mako_splitmix64."""
    if target != "mako_splitmix64":
        raise AssertionError(f"unexpected call target {target} in mako_prng_seed")
    ptr = st.regs[0]
    check_mem_access(st, ptr, 8, True, obligations, f"splitmix_arg_0x{st.pc:x}")
    cur = load_le(st.mem, ptr, 8)
    st.mem = store_le(st.mem, ptr, _SM_NEXT(cur), 8)
    clobber_caller_saved(st, f"sm_{st.steps}")
    st.regs[0] = _SM_OUT(cur)


def _post_prng_seed(e: SymState, r: SymState) -> z3.BoolRef:
    s = e.regs[1]
    outs = []
    for _ in range(4):
        outs.append(_SM_OUT(s))
        s = _SM_NEXT(s)
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == outs[0],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == outs[1],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == outs[2],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == outs[3],
    )


def _post_prng_next(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = load_le(e.mem, e.regs[0] + bv64(0), 8)
    s1 = load_le(e.mem, e.regs[0] + bv64(8), 8)
    s2 = load_le(e.mem, e.regs[0] + bv64(16), 8)
    s3 = load_le(e.mem, e.regs[0] + bv64(24), 8)

    result = z3.RotateLeft(s1 * bv64(5), 7) * bv64(9)
    t = s1 << bv64(17)
    n2 = s2 ^ s0
    n3 = s3 ^ s1
    n1 = s1 ^ n2
    n0 = s0 ^ n3
    n2 = n2 ^ t
    n3 = z3.RotateLeft(n3, 45)

    return z3.And(
        r.regs[0] == result,
        load_le(r.mem, e.regs[0] + bv64(0), 8) == n0,
        load_le(r.mem, e.regs[0] + bv64(8), 8) == n1,
        load_le(r.mem, e.regs[0] + bv64(16), 8) == n2,
        load_le(r.mem, e.regs[0] + bv64(24), 8) == n3,
    )


register_spec(ProofSpec(
    name="mako_splitmix64",
    setup=_setup_splitmix,
    postcond=_post_splitmix,
))

register_spec(ProofSpec(
    name="mako_prng_seed",
    setup=_setup_prng_state,
    call_handler=_seed_call_handler,
    postcond=_post_prng_seed,
))

register_spec(ProofSpec(
    name="mako_prng_next",
    setup=_setup_prng_state,
    postcond=_post_prng_next,
))
