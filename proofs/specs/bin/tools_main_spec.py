"""100% formal machine-code proofs for bin/{mako-sim,mako-bench,mako-test}/main.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)


def _tools_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_os_write":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"os_write_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == bv64(1), z3.ULE(st.regs[2], bv64(4096)))),
        ))
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    if target == "mako_os_clock_ns":
        clobber_caller_saved(st, f"clk_{st.steps}")
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"seed_arg_0x{st.pc:x}")
        clobber_caller_saved(st, f"seed_{st.steps}")
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"next_arg_0x{st.pc:x}")
        clobber_caller_saved(st, f"next_{st.steps}")
        return
    if target == "mako_u256_add":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"uadd_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"uadd_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"uadd_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"uadd_{st.steps}")
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"hex_dst_0x{st.pc:x}")
        clobber_caller_saved(st, f"hex_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target == "mako_cstr_len_bounded":
        max_len = st.regs[1]
        clobber_caller_saved(st, f"cstr_{st.steps}")
        res = z3.BitVec(f"cstr_ret_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, max_len))
        st.regs[0] = res
        return
    if target == "mako_cstr_contains":
        clobber_caller_saved(st, f"cnt_{st.steps}")
        res = z3.BitVec(f"cnt_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_test_print_line":
        clobber_caller_saved(st, f"tpl_{st.steps}")
        return
    if target == "mako_sim_parse_u64_cstr":
        clobber_caller_saved(st, f"spu_{st.steps}")
        return
    if target == "mako_sim_parse_mode":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"spm_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"spm_{st.steps}")
        res = z3.BitVec(f"spm_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(12)))
        st.regs[0] = res
        return
    if target in (
        "mako_sim_run_seed", "mako_sim_run_swarm", "mako_sim_minimize_seed",
        "mako_sim_dispute_swarm", "mako_sim_reorg_swarm",
    ):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"sim_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"sim_{st.steps}")
        res = z3.BitVec(f"sim_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_sim_dispatch_pair":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"sdp_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"sdp_{st.steps}")
        res = z3.BitVec(f"sdp_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW,
                res == bv64(-14), res == bv64(-15),
            )
        )
        st.regs[0] = res
        return
    if target == "mako_bench_run_all":
        clobber_caller_saved(st, f"bra_{st.steps}")
        return
    if target == "mako_sim_print_summary":
        clobber_caller_saved(st, f"sps_{st.steps}")
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"ind_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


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


# --- 1. mako-sim::main ---

def _setup_sim_main(st: SymState) -> None:
    arg1 = z3.BitVec("sim_arg1", 64)
    st.sym_addrs["arg1"] = arg1
    st.regions.append(MemRegion("argv", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("arg1", arg1, bv64(256), writable=False))


register_spec(ProofSpec(
    name="mako-sim::main",
    setup=_setup_sim_main,
    precond=lambda st: load_le(st.mem, st.regs[1] + bv64(8), 8) == st.sym_addrs["arg1"],
    call_handler=_tools_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 2. mako-bench::main ---

register_spec(ProofSpec(
    name="mako-bench::main",
    call_handler=_tools_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))


# --- 3. mako-test::main ---

_TEST_TABLE_CAP = 1024


def _setup_test_runner(st: SymState) -> None:
    tbl = z3.BitVec("sym_mako_test_table", 64)
    st.sym_addrs["mako_test_table"] = tbl
    st.regions.append(MemRegion("argv", st.regs[1], bv64(16), writable=False))
    st.regions.append(
        MemRegion("test_table", tbl, bv64((_TEST_TABLE_CAP + 1) * 16), writable=False)
    )


def _test_pre(st: SymState) -> z3.BoolRef:
    tbl = st.sym_addrs["mako_test_table"]
    end_entry = tbl + bv64(_TEST_TABLE_CAP * 16)
    return z3.And(
        z3.Extract(3, 0, tbl) == z3.BitVecVal(0, 4),
        load_le(st.mem, end_entry, 8) == bv64(0),
    )


def _test_inv(e: SymState, st: SymState) -> z3.BoolRef:
    tbl = e.sym_addrs["mako_test_table"]
    end_entry = tbl + bv64(_TEST_TABLE_CAP * 16)
    return z3.And(
        _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        z3.UGE(st.regs[19], tbl),
        z3.ULE(st.regs[19], end_entry),
        z3.Extract(3, 0, st.regs[19] - tbl) == z3.BitVecVal(0, 4),
        load_le(st.mem, end_entry, 8) == bv64(0),
    )


def _test_var(e: SymState, st: SymState) -> z3.BitVecRef:
    tbl = e.sym_addrs["mako_test_table"]
    end_entry = tbl + bv64(_TEST_TABLE_CAP * 16)
    return (end_entry - st.regs[19]) + bv64(16)


register_spec(ProofSpec(
    name="mako-test::main",
    setup=_setup_test_runner,
    precond=_test_pre,
    call_handler=_tools_call_handler,
    loops=(
        LoopInvariant(
            label=".Lrun_next",
            invariant=_test_inv,
            variant=_test_var,
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
