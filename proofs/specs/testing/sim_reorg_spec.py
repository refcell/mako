"""100% formal machine-code proofs for src/testing/sim/reorg_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)

_SIM_MAX_NODES = 8
_SIMN_SIZE = 128
_SIMW_SIZE = 160
_SIMM_SIZE = 128


def _disjoint(
    a: z3.BitVecRef, alen: z3.BitVecRef, b: z3.BitVecRef, blen: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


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


def _reorg_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_sim_chain_root":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"cr_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cr_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"cr_{st.steps}")
        return
    if target == "mako_sim_reorg_node":
        check_mem_access(st, st.regs[0], _SIMN_SIZE, True, obligations, f"rn_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"rn_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"rn_{st.steps}")
        return
    if target in ("mako_sim_flush_queue", "mako_sim_check_invariants"):
        check_mem_access(st, st.regs[0], _SIMW_SIZE, target == "mako_sim_flush_queue",
                         obligations, f"wc_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"wc_{st.steps}")
        res = z3.BitVec(f"wc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_world_init":
        check_mem_access(st, st.regs[0], _SIMW_SIZE, True, obligations, f"wi_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 512, True, obligations, f"wi_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 2048, True, obligations, f"wi_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"wi_{st.steps}")
        res = z3.BitVec(f"wi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_run_scenario":
        check_mem_access(st, st.regs[0], _SIMW_SIZE, True, obligations, f"rs_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_sim_inject_l1_reorg":
        check_mem_access(st, st.regs[0], _SIMW_SIZE, True, obligations, f"ir_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"ir_{st.steps}")
        res = z3.BitVec(f"ir_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_check_reorg_finalized":
        check_mem_access(st, st.regs[0], _SIMW_SIZE, False, obligations, f"cf_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cf_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"cf_{st.steps}")
        res = z3.BitVec(f"cf_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_reorg_scenario":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"rsc_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"rsc_{st.steps}")
        res = z3.BitVec(f"rsc_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 1. mako_sim_flush_queue ---

def _setup_flush_q(st: SymState) -> None:
    q = z3.BitVec("fq_q", 64)
    st.sym_addrs["q"] = q
    st.regions.append(MemRegion("world", st.regs[0], bv64(_SIMW_SIZE), writable=False))
    st.regions.append(MemRegion("queue", q, bv64(64 * _SIMM_SIZE), writable=True))


def _pre_flush_q(st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, st.regs[0] + bv64(112), 8) == st.sym_addrs["q"],
        _disjoint(st.regs[0], bv64(_SIMW_SIZE), st.sym_addrs["q"], bv64(64 * _SIMM_SIZE)),
    )


register_spec(ProofSpec(
    name="mako_sim_flush_queue",
    setup=_setup_flush_q,
    precond=_pre_flush_q,
    loops=(
        LoopInvariant(
            label=".Lsfq_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[1] == e.sym_addrs["q"],
                z3.ULE(st.regs[2], bv64(64)),
                z3.ULE(st.regs[3], st.regs[2]),
            ),
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 2. mako_sim_reorg_node (exact finalized-immutability & rollback safety theorem) ---

def _setup_reorg_node(st: SymState) -> None:
    st.regions.append(MemRegion("node", st.regs[0], bv64(_SIMN_SIZE), writable=True))
    st.regions.append(MemRegion("new_root", st.regs[2], bv64(32), writable=False))


def _pre_reorg_node(st: SymState) -> z3.BoolRef:
    fin = load_le(st.mem, st.regs[0] + bv64(32), 8)
    safe = load_le(st.mem, st.regs[0] + bv64(24), 8)
    return z3.And(
        _disjoint(st.regs[0], bv64(_SIMN_SIZE), st.regs[2], bv64(32)),
        z3.ULE(fin, safe),
    )


def _post_reorg_node(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[0]
    anchor = e.regs[1]
    nr = e.regs[2]
    fin0 = load_le(e.mem, n + bv64(32), 8)
    safe0 = load_le(e.mem, n + bv64(24), 8)
    fin1 = load_le(r.mem, n + bv64(32), 8)
    safe1 = load_le(r.mem, n + bv64(24), 8)
    uns1 = load_le(r.mem, n + bv64(16), 8)
    pers1 = load_le(r.mem, n + bv64(40), 8)
    root_match = z3.And(
        load_le(r.mem, n + bv64(64), 8) == load_le(e.mem, nr + bv64(0), 8),
        load_le(r.mem, n + bv64(72), 8) == load_le(e.mem, nr + bv64(8), 8),
        load_le(r.mem, n + bv64(80), 8) == load_le(e.mem, nr + bv64(16), 8),
        load_le(r.mem, n + bv64(88), 8) == load_le(e.mem, nr + bv64(24), 8),
        load_le(r.mem, n + bv64(96), 8) == load_le(e.mem, nr + bv64(0), 8),
        load_le(r.mem, n + bv64(104), 8) == load_le(e.mem, nr + bv64(8), 8),
        load_le(r.mem, n + bv64(112), 8) == load_le(e.mem, nr + bv64(16), 8),
        load_le(r.mem, n + bv64(120), 8) == load_le(e.mem, nr + bv64(24), 8),
    )
    return z3.And(
        fin1 == fin0,                   # Finalized immutability theorem
        z3.ULE(fin1, safe1),            # finalized <= safe
        safe1 == uns1,                  # unsafe reset cleanly to safe
        z3.ULE(pers1, safe1),           # persisted <= safe
        z3.ULE(safe1, safe0),           # rollback never advances safe head
        z3.Implies(safe1 == anchor, root_match),
    )


register_spec(ProofSpec(
    name="mako_sim_reorg_node",
    setup=_setup_reorg_node,
    precond=_pre_reorg_node,
    postcond=_post_reorg_node,
))


# --- 3. mako_sim_inject_l1_reorg ---

def _setup_inject_reorg(st: SymState) -> None:
    nodes = z3.BitVec("ir_nodes", 64)
    st.sym_addrs["nodes"] = nodes
    st.regions.append(MemRegion("world", st.regs[0], bv64(_SIMW_SIZE), writable=True))
    st.regions.append(
        MemRegion("nodes", nodes, bv64(_SIM_MAX_NODES * _SIMN_SIZE), writable=True)
    )


def _pre_inject_reorg(st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, st.regs[0] + bv64(96), 8) == st.sym_addrs["nodes"],
        _disjoint(
            st.regs[0], bv64(_SIMW_SIZE),
            st.sym_addrs["nodes"], bv64(_SIM_MAX_NODES * _SIMN_SIZE),
        ),
    )


register_spec(ProofSpec(
    name="mako_sim_inject_l1_reorg",
    setup=_setup_inject_reorg,
    precond=_pre_inject_reorg,
    call_handler=_reorg_call,
    loops=(
        LoopInvariant(
            label=".Lsir_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[21] == e.sym_addrs["nodes"],
                z3.UGE(st.regs[20], bv64(2)),
                z3.ULE(st.regs[20], bv64(_SIM_MAX_NODES)),
                z3.ULE(st.regs[24], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[24],
            havoc_regs=(0, 1, 2, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 4. mako_sim_check_reorg_finalized ---

def _setup_check_reorg(st: SymState) -> None:
    nodes = z3.BitVec("cf_nodes", 64)
    st.sym_addrs["nodes"] = nodes
    st.regions.append(MemRegion("world", st.regs[0], bv64(_SIMW_SIZE), writable=False))
    st.regions.append(MemRegion("pre_fin", st.regs[1], bv64(_SIM_MAX_NODES * 8), writable=False))
    st.regions.append(
        MemRegion("nodes", nodes, bv64(_SIM_MAX_NODES * _SIMN_SIZE), writable=False)
    )


def _pre_check_reorg(st: SymState) -> z3.BoolRef:
    return load_le(st.mem, st.regs[0] + bv64(96), 8) == st.sym_addrs["nodes"]


register_spec(ProofSpec(
    name="mako_sim_check_reorg_finalized",
    setup=_setup_check_reorg,
    precond=_pre_check_reorg,
    call_handler=_reorg_call,
    loops=(
        LoopInvariant(
            label=".Lscrf_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[1] == e.sym_addrs["nodes"],
                st.regs[20] == e.regs[1],
                z3.UGE(st.regs[21], bv64(2)),
                z3.ULE(st.regs[21], bv64(_SIM_MAX_NODES)),
                z3.ULE(st.regs[2], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[2],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 5. mako_sim_reorg_scenario ---

register_spec(ProofSpec(
    name="mako_sim_reorg_scenario",
    stack_limit=2944,
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), writable=True)),
    call_handler=_reorg_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))


# --- 6. mako_sim_reorg_swarm ---

register_spec(ProofSpec(
    name="mako_sim_reorg_swarm",
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), writable=True)),
    call_handler=_reorg_call,
    loops=(
        LoopInvariant(
            label=".Lsrsw2_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[20], bv64(10000)),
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
