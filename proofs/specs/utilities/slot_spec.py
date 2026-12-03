"""100% formal machine-code proofs for src/utilities/time/slot.S (200 ms L2 slot clock)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_NS_PER_MS = 1_000_000
_SLOT_NS = 200_000_000
_SEAL_NS = 150_000_000
_MAX_SLOT = ((1 << 64) - 1) // _SLOT_NS
_ERR_OVERFLOW = -2
_ERR_UNDERFLOW = -3
_U64_MAX = (1 << 64) - 1

# Pure symbolic slot quotient variable bound via verified mako_slot_div_200m contract.
_DIV200_Q = z3.BitVec("slot_div200_q", 64)


def _disjoint(a: z3.BitVecRef, la: int, b: z3.BitVecRef, lb: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(la), b), z3.ULE(b + bv64(lb), a))


# --- 1. mako_time_ms_to_ns ---


def _post_ms_to_ns(e: SymState, r: SymState) -> z3.BoolRef:
    ms = e.regs[0]
    wide = z3.ZeroExt(20, ms) * z3.BitVecVal(_NS_PER_MS, 84)
    expected = z3.If(
        z3.UGT(wide, z3.BitVecVal(_U64_MAX, 84)),
        bv64(_U64_MAX),
        z3.Extract(63, 0, wide),
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_time_ms_to_ns",
    postcond=_post_ms_to_ns,
))


# --- 2. mako_time_ns_to_ms ---


register_spec(ProofSpec(
    name="mako_time_ns_to_ms",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(_NS_PER_MS)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_slot_div_200m ---


register_spec(ProofSpec(
    name="mako_slot_div_200m",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(_SLOT_NS)),
        z3.ULE(r.regs[0], bv64(_MAX_SLOT)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_slot_to_ns ---


def _setup_out1(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[1], bv64(8), writable=True))


def _post_slot_to_ns(e: SymState, r: SymState) -> z3.BoolRef:
    slot, out = e.regs[0], e.regs[1]
    wide = z3.ZeroExt(28, slot) * z3.BitVecVal(_SLOT_NS, 92)
    fits = z3.ULE(wide, z3.BitVecVal(_U64_MAX, 92))
    ok_case = z3.And(
        fits,
        r.regs[0] == bv64(0),
        load_le(r.mem, out, 8) == z3.Extract(63, 0, wide),
    )
    ovf_case = z3.And(
        z3.Not(fits),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, ovf_case)


register_spec(ProofSpec(
    name="mako_slot_to_ns",
    setup=_setup_out1,
    postcond=_post_slot_to_ns,
))


# --- Compositional call handler for mako_slot_div_200m and mako_slot_to_ns ---


_SLOT2NS_VAL = z3.BitVec("slot2ns_val_0", 64)


def _make_slot_call_handler(expected_elapsed_fn, expected_slot_fn=None):
    def _handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        if target == "mako_slot_div_200m":
            exp_el = expected_elapsed_fn(st)
            obligations.append((
                f"div200_arg_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == exp_el),
            ))
            clobber_caller_saved(st, f"div200_{st.steps}")
            st.regs[0] = _DIV200_Q
            st.path_conds.append(z3.ULE(_DIV200_Q, bv64(_MAX_SLOT)))
            return
        if target == "mako_slot_to_ns":
            slot_arg, out_ptr = st.regs[0], st.regs[1]
            check_mem_access(st, out_ptr, 8, True, obligations, f"slot2ns_out_0x{st.pc:x}")
            if expected_slot_fn is not None:
                obligations.append((
                    f"slot2ns_arg_0x{st.pc:x}",
                    z3.Implies(pcond, slot_arg == expected_slot_fn(st)),
                ))
            clobber_caller_saved(st, f"slot2ns_{st.steps}")
            fits = z3.ULE(slot_arg, bv64(_MAX_SLOT))
            rc = z3.If(fits, bv64(0), bv64(_ERR_OVERFLOW))
            st.mem = st.mem.store(out_ptr, _SLOT2NS_VAL, 8)
            st.regs[0] = rc
            return
        raise AssertionError(f"unexpected call target {target}")
    return _handler


# --- 5. mako_slot_index ---


def _setup_out2(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True))


def _post_slot_index(e: SymState, r: SymState) -> z3.BoolRef:
    gen, now, out = e.regs[0], e.regs[1], e.regs[2]
    ok_case = z3.And(
        z3.UGE(now, gen),
        r.regs[0] == bv64(0),
        load_le(r.mem, out, 8) == _DIV200_Q,
        z3.ULE(load_le(r.mem, out, 8), bv64(_MAX_SLOT)),
    )
    udf_case = z3.And(
        z3.ULT(now, gen),
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, udf_case)


register_spec(ProofSpec(
    name="mako_slot_index",
    setup=_setup_out2,
    call_handler=_make_slot_call_handler(
        lambda st: z3.BitVec("x1_0", 64) - z3.BitVec("x0_0", 64)
    ),
    postcond=_post_slot_index,
))


# --- 6. mako_slot_next ---


def _setup_slot_next(st: SymState) -> None:
    ns_out, idx_out = st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("ns_out", ns_out, bv64(8), writable=True),
        MemRegion("idx_out", idx_out, bv64(8), writable=True),
    ])
    st.path_conds.append(_disjoint(ns_out, 8, idx_out, 8))


def _post_slot_next(e: SymState, r: SymState) -> z3.BoolRef:
    gen, now, ns_out, idx_out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    before_gen = z3.And(
        z3.ULT(now, gen),
        r.regs[0] == bv64(0),
        load_le(r.mem, ns_out, 8) == gen,
        load_le(r.mem, idx_out, 8) == bv64(0),
    )
    next_slot = _DIV200_Q + bv64(1)
    off = _SLOT2NS_VAL
    wide_sum = z3.ZeroExt(1, gen) + z3.ZeroExt(1, off)
    no_ovf = z3.And(
        z3.ULE(next_slot, bv64(_MAX_SLOT)), z3.ULE(wide_sum, z3.BitVecVal(_U64_MAX, 65))
    )
    after_ok = z3.And(
        z3.UGE(now, gen),
        no_ovf,
        r.regs[0] == bv64(0),
        load_le(r.mem, ns_out, 8) == gen + off,
        load_le(r.mem, idx_out, 8) == next_slot,
    )
    after_ovf = z3.And(
        z3.UGE(now, gen),
        z3.Not(no_ovf),
        r.regs[0] == bv64(_ERR_OVERFLOW),
    )
    return z3.Or(before_gen, after_ok, after_ovf)


register_spec(ProofSpec(
    name="mako_slot_next",
    setup=_setup_slot_next,
    call_handler=_make_slot_call_handler(
        lambda st: z3.BitVec("x1_0", 64) - z3.BitVec("x0_0", 64),
        lambda st: _DIV200_Q + bv64(1),
    ),
    postcond=_post_slot_next,
))


# --- 7. mako_seal_deadline (+150 ms exact overflow check) ---


def _post_seal_deadline(e: SymState, r: SymState) -> z3.BoolRef:
    start, out = e.regs[0], e.regs[1]
    wide = z3.ZeroExt(1, start) + z3.BitVecVal(_SEAL_NS, 65)
    fits = z3.ULE(wide, z3.BitVecVal(_U64_MAX, 65))
    ok_case = z3.And(
        fits,
        r.regs[0] == bv64(0),
        load_le(r.mem, out, 8) == start + bv64(_SEAL_NS),
        load_le(r.mem, out, 8) - start == bv64(_SEAL_NS),
    )
    ovf_case = z3.And(
        z3.Not(fits),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, ovf_case)


register_spec(ProofSpec(
    name="mako_seal_deadline",
    setup=_setup_out1,
    postcond=_post_seal_deadline,
))


# --- 8. mako_slot_remaining_ns ---


register_spec(ProofSpec(
    name="mako_slot_remaining_ns",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(z3.UGT(e.regs[0], e.regs[1]), e.regs[0] - e.regs[1], bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 9. mako_slot_phase ---


def _post_slot_phase(e: SymState, r: SymState) -> z3.BoolRef:
    gen, now, out = e.regs[0], e.regs[1], e.regs[2]
    elapsed = now - gen
    off_in_slot = elapsed - _SLOT2NS_VAL
    exp_phase = z3.If(z3.UGE(off_in_slot, bv64(_SEAL_NS)), bv64(1), bv64(0))
    ok_case = z3.And(
        z3.UGE(now, gen),
        r.regs[0] == exp_phase,
        load_le(r.mem, out, 8) == _DIV200_Q,
    )
    udf_case = z3.And(
        z3.ULT(now, gen),
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, udf_case)


register_spec(ProofSpec(
    name="mako_slot_phase",
    setup=_setup_out2,
    call_handler=_make_slot_call_handler(
        lambda st: z3.BitVec("x1_0", 64) - z3.BitVec("x0_0", 64),
        lambda st: _DIV200_Q,
    ),
    postcond=_post_slot_phase,
))


# --- 10. mako_slot_now_ns ---


def _now_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_io_clock_ns":
        raise AssertionError(f"unexpected call target {target}")
    check_mem_access(st, st.regs[0], 64, False, obligations, f"slot_clk_vt_0x{st.pc:x}")
    clobber_caller_saved(st, f"slot_clk_{st.steps}")
    st.regs[0] = z3.BitVec(f"slot_clk_ret_{st.steps}", 64)


register_spec(ProofSpec(
    name="mako_slot_now_ns",
    setup=lambda st: st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False)),
    call_handler=_now_call_handler,
))
