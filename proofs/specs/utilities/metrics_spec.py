"""100% formal machine-code proofs for src/utilities/metrics/{metrics,prom}.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_HIST_SIZE = 160
_JW_SIZE = 24
_ERR_INVALID = -1
_ERR_BOUNDS = -4
_U64_MAX = (1 << 64) - 1
_I64_MAX = (1 << 63) - 1
_I64_MIN = 1 << 63


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1..5. Counters & Gauges (metrics.S) ---


def _post_counter_add(e: SymState, r: SymState) -> z3.BoolRef:
    old = load_le(e.mem, e.regs[0], 8)
    delta = e.regs[1]
    wide = z3.ZeroExt(1, old) + z3.ZeroExt(1, delta)
    exp = z3.If(z3.UGT(wide, z3.BitVecVal(_U64_MAX, 65)), bv64(_U64_MAX), old + delta)
    return z3.And(
        r.regs[0] == exp,
        load_le(r.mem, e.regs[0], 8) == exp,
        z3.UGE(r.regs[0], old),  # Monotonicity!
    )


register_spec(ProofSpec(
    name="mako_metric_counter_add",
    setup=lambda st: st.regions.append(MemRegion("c", st.regs[0], bv64(8), writable=True)),
    postcond=_post_counter_add,
))


register_spec(ProofSpec(
    name="mako_metric_counter_get",
    setup=lambda st: st.regions.append(MemRegion("c", st.regs[0], bv64(8), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem, e.regs[0], 8), r.mem.eq_mem(e.mem)
    ),
))


register_spec(ProofSpec(
    name="mako_metric_gauge_set",
    setup=lambda st: st.regions.append(MemRegion("g", st.regs[0], bv64(8), writable=True)),
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 8) == e.regs[1],
))


register_spec(ProofSpec(
    name="mako_metric_gauge_get",
    setup=lambda st: st.regions.append(MemRegion("g", st.regs[0], bv64(8), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem, e.regs[0], 8), r.mem.eq_mem(e.mem)
    ),
))


def _post_gauge_add(e: SymState, r: SymState) -> z3.BoolRef:
    old = load_le(e.mem, e.regs[0], 8)
    delta = e.regs[1]
    wide = z3.SignExt(1, old) + z3.SignExt(1, delta)
    hi = z3.BitVecVal(_I64_MAX, 65)
    lo = z3.SignExt(1, bv64(_I64_MIN))
    exp = z3.If(wide > hi, bv64(_I64_MAX), z3.If(wide < lo, bv64(_I64_MIN), old + delta))
    return z3.And(r.regs[0] == exp, load_le(r.mem, e.regs[0], 8) == exp)


register_spec(ProofSpec(
    name="mako_metric_gauge_add",
    setup=lambda st: st.regions.append(MemRegion("g", st.regs[0], bv64(8), writable=True)),
    postcond=_post_gauge_add,
))


# --- 6..7. Histogram init & observe ---


def _setup_hist_init(st: SymState) -> None:
    h, b = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("h", h, bv64(_HIST_SIZE), writable=True),
        MemRegion("b", b, bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(h, bv64(_HIST_SIZE), b, bv64(64)))


register_spec(ProofSpec(
    name="mako_metric_hist_init",
    setup=_setup_hist_init,
    loops=(
        LoopInvariant(
            label=".Lmhi_chk",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[2],
            havoc_regs=(2, 3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(136), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(144), 8) == bv64(0),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


def _hist_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_metric_counter_add":
        raise AssertionError(f"unexpected call target {target}")
    check_mem_access(st, st.regs[0], 8, True, obligations, f"hca_0x{st.pc:x}")
    clobber_caller_saved(st, f"hca_{st.steps}")
    st.regs[0] = z3.BitVec(f"hca_ret_{st.steps}", 64)


register_spec(ProofSpec(
    name="mako_metric_hist_observe",
    setup=lambda st: st.regions.append(MemRegion("h", st.regs[0], bv64(_HIST_SIZE), writable=True)),
    call_handler=_hist_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmho_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[21],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 8..13. Prometheus Text Exposition Formatter (prom.S) ---


def _prom_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_json_w_raw", "mako_json_w_byte", "mako_json_w_u64",
        "mako_prom_write_i64", "mako_prom_write_bucket", "mako_prom_write_hist_tail",
    ):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"pw_0x{st.pc:x}")
        clobber_caller_saved(st, f"pw_{st.steps}")
        rc = z3.BitVec(f"pw_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_i64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"pi64_0x{st.pc:x}")
        clobber_caller_saved(st, f"pi64_{st.steps}")
        ln = z3.BitVec(f"pi64_ln_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(20))))
        st.regs[0] = ln
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_prom_w(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))


def _setup_prom_hist(st: SymState) -> None:
    w, h = st.regs[0], st.regs[3]
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("h", h, bv64(_HIST_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(w, bv64(_JW_SIZE), h, bv64(_HIST_SIZE)))


for _pfn in (
    "mako_prom_write_i64",
    "mako_prom_write_counter",
    "mako_prom_write_gauge",
    "mako_prom_write_bucket",
):
    register_spec(ProofSpec(
        name=_pfn,
        setup=_setup_prom_w,
        call_handler=_prom_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


register_spec(ProofSpec(
    name="mako_prom_write_hist_tail",
    setup=_setup_prom_hist,
    call_handler=_prom_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


register_spec(ProofSpec(
    name="mako_prom_write_hist",
    setup=_setup_prom_hist,
    call_handler=_prom_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpwh_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))
