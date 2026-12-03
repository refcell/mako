"""100% formal machine-code proofs for src/testing/substr.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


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


# --- 1. mako_mem_eq_at ---

def _setup_mem_eq(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], st.regs[2], writable=False))
    st.regions.append(MemRegion("b", st.regs[1], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_mem_eq_at",
    setup=_setup_mem_eq,
    loops=(
        LoopInvariant(
            label=".Lmea_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_cstr_contains ---

def _contains_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_mem_eq_at":
        raise AssertionError(f"unexpected target {target}")
    clobber_caller_saved(st, f"eq_{st.steps}")
    res = z3.BitVec(f"eq_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
    st.regs[0] = res


register_spec(ProofSpec(
    name="mako_cstr_contains",
    setup=lambda st: (
        st.regions.append(MemRegion("hay", st.regs[0], st.regs[1], writable=False)),
        st.regions.append(MemRegion("needle", st.regs[2], st.regs[3], writable=False)),
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 20)),
    call_handler=_contains_call,
    loops=(
        LoopInvariant(
            label=".Lcc_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1] - e.regs[3],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(e.regs[3], e.regs[1]),
                z3.ULE(st.regs[23], st.regs[20] + bv64(1)),
            ),
            variant=lambda e, st: (st.regs[20] + bv64(1)) - st.regs[23],
            havoc_regs=(0, 1, 2, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 3. mako_test_print_line ---

def _print_line_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_write":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"tpl_wr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == bv64(1), z3.ULE(st.regs[2], bv64(4096)))),
        ))
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"tpl_dec_0x{st.pc:x}")
        clobber_caller_saved(st, f"dec_{st.steps}")
        res = z3.BitVec(f"dec_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(20))))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_test_print_line",
    setup=lambda st: st.regions.append(MemRegion("name", st.regs[1], st.regs[2], writable=False)),
    precond=lambda st: z3.ULE(st.regs[2], bv64(256)),
    call_handler=_print_line_call,
))
