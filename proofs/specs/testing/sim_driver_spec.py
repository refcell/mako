"""100% formal machine-code proofs for src/testing/sim/driver.S (DST scenario runner)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_NOT_FOUND = bv64(-13)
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


# --- 1. mako_sim_chain_root ---

def _chain_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_keccak256":
        raise AssertionError(f"unexpected target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    check_mem_access(st, st.regs[0], 32, True, obligations, f"cr_o_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 40, False, obligations, f"cr_i_0x{st.pc:x}")
    obligations.append((f"cr_len_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(40))))
    clobber_caller_saved(st, f"k256_{st.steps}")


register_spec(ProofSpec(
    name="mako_sim_chain_root",
    setup=lambda st: (
        st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True)),
        st.regions.append(MemRegion("parent", st.regs[1], bv64(32), writable=False)),
    ),
    call_handler=_chain_call,
))


# --- Shared driver call handler ---

def _drv_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_sim_chain_root":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"d_cr_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"d_cr_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"dcr_{st.steps}")
        return
    if target in ("mako_sim_disk_persist", "mako_sim_node_crash", "mako_sim_node_restart"):
        check_mem_access(st, st.regs[0], 160, False, obligations, f"d_nd_0x{st.pc:x}")
        clobber_caller_saved(st, f"dnd_{st.steps}")
        res = z3.BitVec(f"dnd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_net_send":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_ns_0x{st.pc:x}")
        clobber_caller_saved(st, f"dns_{st.steps}")
        res = z3.BitVec(f"dns_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK,
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_net_recv":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_nr_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"d_nr_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 48, True, obligations, f"d_nr_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"dnr_{st.steps}")
        res = z3.BitVec(f"dnr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.ULE(res, bv64(48)), res == _MAKO_ERR_NOT_FOUND, res == _MAKO_ERR_BOUNDS,
        ))
        st.regs[0] = res
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"d_pr_0x{st.pc:x}")
        clobber_caller_saved(st, f"dpr_{st.steps}")
        return
    if target == "mako_sim_clock_advance":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_ca_0x{st.pc:x}")
        clobber_caller_saved(st, f"dca_{st.steps}")
        res = z3.BitVec(f"dca_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_OVERFLOW))
        st.regs[0] = res
        return
    if target == "mako_sim_tick_sequencer":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_ts_0x{st.pc:x}")
        clobber_caller_saved(st, f"dts_{st.steps}")
        res = z3.BitVec(f"dts_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_step_verifier":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_sv_0x{st.pc:x}")
        clobber_caller_saved(st, f"dsv_{st.steps}")
        return
    if target == "mako_sim_check_invariants":
        check_mem_access(st, st.regs[0], 160, False, obligations, f"d_ci_0x{st.pc:x}")
        clobber_caller_saved(st, f"dci_{st.steps}")
        res = z3.BitVec(f"dci_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_tick_all":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_ta_0x{st.pc:x}")
        clobber_caller_saved(st, f"dta_{st.steps}")
        res = z3.BitVec(f"dta_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_seq_advance":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"d_sa_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, True, obligations, f"d_sa_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"dsa_{st.steps}")
        return
    if target == "mako_sim_mix_digest":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"d_md_0x{st.pc:x}")
        clobber_caller_saved(st, f"dmd_{st.steps}")
        return
    if target == "mako_sim_apply_block":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"d_ab_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"d_ab_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"dab_{st.steps}")
        res = z3.BitVec(f"dab_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


# --- 2. mako_sim_tick_sequencer ---

def _setup_world_nodes(st: SymState) -> None:
    wp = st.regs[0]
    nodes_p = z3.BitVec("dn_nodes", 64)
    ncnt = z3.BitVec("dn_ncnt", 64)
    st.sym_addrs.update({"nodes_p": nodes_p, "ncnt": ncnt})
    st.regions.append(MemRegion("world", wp, bv64(160), writable=True))
    st.regions.append(MemRegion("nodes", nodes_p, ncnt << bv64(7), writable=True))


def _pre_world_nodes(st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, st.regs[0] + bv64(96), 8) == st.sym_addrs["nodes_p"],
        load_le(st.mem, st.regs[0] + bv64(104), 8) == st.sym_addrs["ncnt"],
        z3.UGE(st.sym_addrs["ncnt"], bv64(1)),
        z3.ULE(st.sym_addrs["ncnt"], bv64(8)),
    )

register_spec(ProofSpec(
    name="mako_sim_seq_advance",
    setup=lambda st: (
        st.regions.append(MemRegion("node0", st.regs[0], bv64(128), writable=True)),
        st.regions.append(MemRegion("msg", st.regs[1], bv64(48), writable=True)),
    ),
    call_handler=_drv_call,
))


register_spec(ProofSpec(
    name="mako_sim_tick_sequencer",
    setup=_setup_world_nodes,
    precond=_pre_world_nodes,
    call_handler=_drv_call,
    loops=(
        LoopInvariant(
            label=".Lsts_bcast",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 112, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[21] == e.sym_addrs["ncnt"],
                z3.UGE(st.regs[22], bv64(1)),
                z3.ULE(st.regs[22], e.sym_addrs["ncnt"]),
            ),
            variant=lambda e, st: e.sym_addrs["ncnt"] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 3. mako_sim_step_verifier ---

register_spec(ProofSpec(
    name="mako_sim_step_verifier",
    setup=_setup_world_nodes,
    precond=lambda st: z3.And(
        _pre_world_nodes(st),
        z3.ULT(st.regs[1], st.sym_addrs["ncnt"]),
    ),
    call_handler=_drv_call,
))


# --- 4. mako_sim_tick_all ---

register_spec(ProofSpec(
    name="mako_sim_tick_all",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    call_handler=_drv_call,
    loops=(
        LoopInvariant(
            label=".Lsta_vloop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], bv64(8)),
                z3.UGE(st.regs[21], bv64(1)),
                z3.ULE(st.regs[21], z3.If(z3.UGE(st.regs[20], bv64(1)), st.regs[20], bv64(1))),
            ),
            variant=lambda e, st: z3.If(
                z3.UGE(st.regs[20], st.regs[21]), st.regs[20] - st.regs[21], bv64(0)
            ),
            havoc_regs=(0, 1, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))

register_spec(ProofSpec(
    name="mako_sim_mix_digest",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    call_handler=_drv_call,
))

register_spec(ProofSpec(
    name="mako_sim_apply_block",
    setup=lambda st: (
        st.regions.append(MemRegion("node", st.regs[0], bv64(128), writable=True)),
        st.regions.append(MemRegion("msg", st.regs[1], bv64(48), writable=False)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 5. mako_sim_run_scenario ---

register_spec(ProofSpec(
    name="mako_sim_run_scenario",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    call_handler=_drv_call,
    loops=(
        LoopInvariant(
            label=".Lsrs_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 32, (19, 20)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))
