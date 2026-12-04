"""100% formal machine-code proofs for src/testing/sim/cli.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_FULL = bv64(-14)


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


def _cli_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_cstr_len_bounded":
        max_l = st.regs[1]
        clobber_caller_saved(st, f"cl_{st.steps}")
        res = z3.BitVec(f"cl_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, max_l))
        st.regs[0] = res
        return
    if target == "mako_dec_to_u64":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"du_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"du_{st.steps}")
        res = z3.BitVec(f"du_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_sim_world_init":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"wi_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 512, True, obligations, f"wi_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 2048, True, obligations, f"wi_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"wi_{st.steps}")
        res = z3.BitVec(f"wi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_run_scenario":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"rs_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_sim_run_seed":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"rse_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"rse_{st.steps}")
        res = z3.BitVec(f"rse_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"ud_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"ud_{st.steps}")
        res = z3.BitVec(f"ud_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(20))))
        st.regs[0] = res
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"hx_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"hx_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target == "mako_sim_write_u64_dec":
        clobber_caller_saved(st, f"wud_{st.steps}")
        return
    if target == "mako_sim_print_banner":
        clobber_caller_saved(st, f"spb_{st.steps}")
        return
    if target == "mako_sim_print_banner_hi":
        clobber_caller_saved(st, f"spbh_{st.steps}")
        return
    if target in (
        "mako_sim_run_swarm", "mako_sim_minimize_seed",
        "mako_sim_reorg_swarm", "mako_sim_partition_swarm",
        "mako_sim_challenge_swarm", "mako_sim_equivocation_swarm",
        "mako_sim_e2e_swarm", "mako_sim_zkworker_swarm", "mako_sim_registrar_swarm",
        "mako_sim_pipeline_swarm", "mako_sim_agg_swarm",
    ):
        check_mem_access(st, st.regs[2], 8, True, obligations, f"sw_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"sw_{st.steps}")
        res = z3.BitVec(f"sw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_OVERFLOW, res == _MAKO_ERR_FULL, res == bv64(-15),
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_dispute_swarm":
        clobber_caller_saved(st, f"ds_{st.steps}")
        res = z3.BitVec(f"ds_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_os_write":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"cli_wr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == bv64(1), z3.ULE(st.regs[2], bv64(4096)))),
        ))
        clobber_caller_saved(st, f"wr_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_sim_parse_u64_cstr",
    setup=lambda st: st.regions.append(MemRegion("s", st.regs[0], bv64(20), writable=False)),
    call_handler=_cli_call,
))

register_spec(ProofSpec(
    name="mako_sim_run_seed",
    stack_limit=2880,
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), writable=True)),
    call_handler=_cli_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))

register_spec(ProofSpec(
    name="mako_sim_run_swarm",
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), writable=True)),
    call_handler=_cli_call,
    loops=(
        LoopInvariant(
            label=".Lsrsw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[20], bv64(100000)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 19, 20, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))

register_spec(ProofSpec(
    name="mako_sim_minimize_seed",
    setup=lambda st: st.regions.append(MemRegion("out_min", st.regs[2], bv64(8), writable=True)),
    call_handler=_cli_call,
    loops=(
        LoopInvariant(
            label=".Lsms_bsearch",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[22] == e.regs[2],
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], st.regs[21]),
                z3.ULE(st.regs[21], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[20],
            havoc_regs=(0, 1, 2, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))

register_spec(ProofSpec(
    name="mako_sim_write_u64_dec",
    call_handler=_cli_call,
))

register_spec(ProofSpec(
    name="mako_sim_print_summary",
    call_handler=_cli_call,
))

register_spec(ProofSpec(
    name="mako_sim_print_banner",
    call_handler=_cli_call,
))

register_spec(ProofSpec(
    name="mako_sim_print_banner_hi",
    call_handler=_cli_call,
))

register_spec(ProofSpec(
    name="mako_sim_parse_mode",
    setup=lambda st: st.regions.append(MemRegion("out_def", st.regs[1], bv64(8), writable=True)),
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(12)),
))

register_spec(ProofSpec(
    name="mako_sim_dispatch_pair",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    call_handler=_cli_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_OVERFLOW, r.regs[0] == _MAKO_ERR_FULL, r.regs[0] == bv64(-15),
    ),
))
