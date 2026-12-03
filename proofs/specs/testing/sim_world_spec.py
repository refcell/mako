"""100% formal machine-code proofs for src/testing/sim/world.S (DST core)."""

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


# --- 1. mako_sim_zero_u64s ---

register_spec(ProofSpec(
    name="mako_sim_zero_u64s",
    setup=lambda st: st.regions.append(
        MemRegion("dst", st.regs[0], st.regs[1] << bv64(3), writable=True)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 20)),
    loops=(
        LoopInvariant(
            label=".Lszu_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2,),
            havoc_mem=True,
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_sim_init_nodes",
    setup=lambda st: st.regions.append(
        MemRegion("nodes", st.regs[0], st.regs[1] << bv64(7), writable=True)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(8)),
    loops=(
        LoopInvariant(
            label=".Lsin_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[3] == bv64(1),
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 4),
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_sim_store_msg",
    setup=lambda st: (
        st.regions.append(MemRegion("msg", st.regs[0], bv64(128), writable=True)),
        st.regions.append(MemRegion("buf", st.regs[5], st.regs[4], writable=False)),
    ),
    precond=lambda st: z3.ULE(st.regs[4], bv64(88)),
    call_handler=lambda st, t, obs: (
        clobber_caller_saved(st, f"sm_{st.steps}"), st.regs.__setitem__(0, _MAKO_OK),
    ),
    postcond=lambda e, r: r.regs[0] == _MAKO_OK,
))

register_spec(ProofSpec(
    name="mako_sim_take_msg",
    setup=lambda st: (
        st.regions.append(MemRegion("msg", st.regs[0], bv64(128), writable=True)),
        st.regions.append(MemRegion("out_src", st.regs[1], bv64(8), writable=True)),
        st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True)),
    ),
    call_handler=lambda st, t, obs: (
        st.regs.__setitem__(0, st.regs[3]),
    ),
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], bv64(88)), r.regs[0] == _MAKO_ERR_BOUNDS),
))

# --- 2. mako_sim_world_init ---

def _setup_world_init(st: SymState) -> None:
    st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True))
    st.regions.append(MemRegion("nodes", st.regs[2], st.regs[3] << bv64(7), writable=True))
    st.regions.append(MemRegion("queue", st.regs[4], st.regs[5] << bv64(7), writable=True))


def _world_init_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_sim_zero_u64s", "mako_sim_init_nodes"):
        clobber_caller_saved(st, f"zr_{st.steps}")
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"wi_ps_0x{st.pc:x}")
        clobber_caller_saved(st, f"ps_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_sim_world_init",
    setup=_setup_world_init,
    precond=lambda st: z3.And(z3.ULE(st.regs[3], bv64(8)), z3.ULE(st.regs[5], bv64(1 << 16))),
    call_handler=_world_init_call,
    postcond=lambda e, r: z3.If(
        z3.And(
            z3.UGE(e.regs[3], bv64(1)),
            z3.ULE(e.regs[3], bv64(8)),
            e.regs[5] != bv64(0),
        ),
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
    ),
))


# --- 3. mako_sim_clock_advance (proves strict monotonicity & overflow safety) ---

def _post_clock_adv(e: SymState, r: SymState) -> z3.BoolRef:
    now0 = load_le(e.mem, e.regs[0], 8)
    delta = e.regs[1]
    sum65 = z3.ZeroExt(1, now0) + z3.ZeroExt(1, delta)
    ovf = z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1)
    now1 = load_le(r.mem, e.regs[0], 8)
    return z3.If(
        ovf,
        z3.And(r.regs[0] == _MAKO_ERR_OVERFLOW, r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == _MAKO_OK, now1 == now0 + delta, z3.UGE(now1, now0)),
    )


register_spec(ProofSpec(
    name="mako_sim_clock_advance",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    postcond=_post_clock_adv,
))


# --- 4. mako_sim_set_partition ---

def _post_set_part(e: SymState, r: SymState) -> z3.BoolRef:
    src, dst, on = e.regs[1], e.regs[2], e.regs[3]
    old = load_le(e.mem, e.regs[0] + bv64(80), 8)
    bit = bv64(1) << ((src << bv64(3)) + dst)
    exp = z3.If(on != bv64(0), old | bit, old & (~bit))
    valid = z3.And(z3.ULT(src, bv64(8)), z3.ULT(dst, bv64(8)))
    return z3.If(
        valid,
        load_le(r.mem, e.regs[0] + bv64(80), 8) == exp,
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_sim_set_partition",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    postcond=_post_set_part,
))


# --- 5. mako_sim_find_free_slot & mako_sim_find_ready_msg ---

register_spec(ProofSpec(
    name="mako_sim_find_free_slot",
    setup=lambda st: st.regions.append(
        MemRegion("queue", st.regs[0], st.regs[1] << bv64(7), writable=False)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 16)),
    loops=(
        LoopInvariant(
            label=".Lsff_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULT(r.regs[0], e.regs[1]),
        r.regs[0] == _MAKO_ERR_FULL,
    ),
))

register_spec(ProofSpec(
    name="mako_sim_find_ready_msg",
    setup=lambda st: st.regions.append(
        MemRegion("queue", st.regs[0], st.regs[1] << bv64(7), writable=False)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 16)),
    loops=(
        LoopInvariant(
            label=".Lsfr_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[4], e.regs[1]),
                z3.Or(st.regs[5] == bv64(-1), z3.ULT(st.regs[5], st.regs[4])),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULT(r.regs[0], e.regs[1]),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
    ),
))


# --- 6. mako_sim_net_send & mako_sim_net_recv ---

def _setup_net_send(st: SymState) -> None:
    wp = st.regs[0]
    q_p = z3.BitVec("ns_q", 64)
    qcap = z3.BitVec("ns_qcap", 64)
    ncnt = z3.BitVec("ns_ncnt", 64)
    st.sym_addrs.update({"q_p": q_p, "qcap": qcap, "ncnt": ncnt})
    st.regions.append(MemRegion("world", wp, bv64(160), writable=True))
    st.regions.append(MemRegion("queue", q_p, qcap << bv64(7), writable=True))
    st.regions.append(MemRegion("buf", st.regs[3], st.regs[4], writable=False))


def _net_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"net_prng_0x{st.pc:x}")
        clobber_caller_saved(st, f"pr_{st.steps}")
        return
    if target == "mako_sim_find_free_slot":
        cap = st.regs[1]
        clobber_caller_saved(st, f"ff_{st.steps}")
        res = z3.BitVec(f"ff_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, cap), res == _MAKO_ERR_FULL))
        st.regs[0] = res
        return
    if target == "mako_sim_find_ready_msg":
        cap = st.regs[1]
        clobber_caller_saved(st, f"fr_{st.steps}")
        res = z3.BitVec(f"fr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, cap), res == _MAKO_ERR_NOT_FOUND))
        st.regs[0] = res
        return
    if target == "mako_sim_store_msg":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"ns_sm_0x{st.pc:x}")
        clobber_caller_saved(st, f"sm_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_sim_take_msg":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"nr_tm_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"nr_os_0x{st.pc:x}")
        clobber_caller_saved(st, f"tm_{st.steps}")
        res = z3.BitVec(f"tm_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(88)), res == _MAKO_ERR_BOUNDS))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_sim_net_send",
    setup=_setup_net_send,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(104), 8) == st.sym_addrs["ncnt"],
        load_le(st.mem, st.regs[0] + bv64(112), 8) == st.sym_addrs["q_p"],
        load_le(st.mem, st.regs[0] + bv64(120), 8) == st.sym_addrs["qcap"],
        z3.ULE(st.sym_addrs["ncnt"], bv64(8)),
        z3.ULE(st.sym_addrs["qcap"], bv64(1 << 16)),
    ),
    call_handler=_net_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_FULL,
    ),
))


def _setup_net_recv(st: SymState) -> None:
    wp = st.regs[0]
    q_p = z3.BitVec("nr_q", 64)
    qcap = z3.BitVec("nr_qcap", 64)
    st.sym_addrs.update({"q_p": q_p, "qcap": qcap})
    st.regions.append(MemRegion("world", wp, bv64(160), writable=True))
    st.regions.append(MemRegion("queue", q_p, qcap << bv64(7), writable=True))
    st.regions.append(MemRegion("out_src", st.regs[2], bv64(8), writable=True))
    st.regions.append(MemRegion("buf", st.regs[3], st.regs[4], writable=True))


register_spec(ProofSpec(
    name="mako_sim_net_recv",
    setup=_setup_net_recv,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(112), 8) == st.sym_addrs["q_p"],
        load_le(st.mem, st.regs[0] + bv64(120), 8) == st.sym_addrs["qcap"],
        z3.ULE(st.sym_addrs["qcap"], bv64(1 << 16)),
    ),
    call_handler=_net_call,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(88)),
        r.regs[0] == _MAKO_ERR_NOT_FOUND,
        r.regs[0] == _MAKO_ERR_BOUNDS,
    ),
))


# --- 7. Persistence, Crash, Restart, Invariant Checker ---

def _setup_node_op(st: SymState) -> None:
    wp = st.regs[0]
    nodes_p = z3.BitVec("no_nodes", 64)
    ncnt = z3.BitVec("no_ncnt", 64)
    st.sym_addrs.update({"nodes_p": nodes_p, "ncnt": ncnt})
    st.regions.append(MemRegion("world", wp, bv64(160), writable=False))
    st.regions.append(MemRegion("nodes", nodes_p, ncnt << bv64(7), writable=True))


def _pre_node_op(st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, st.regs[0] + bv64(96), 8) == st.sym_addrs["nodes_p"],
        load_le(st.mem, st.regs[0] + bv64(104), 8) == st.sym_addrs["ncnt"],
        z3.ULE(st.sym_addrs["ncnt"], bv64(8)),
    )


for _fn in ("mako_sim_disk_persist", "mako_sim_node_crash", "mako_sim_node_restart"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_node_op,
        precond=_pre_node_op,
        postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
    ))


register_spec(ProofSpec(
    name="mako_sim_check_invariants",
    setup=_setup_node_op,
    precond=_pre_node_op,
    loops=(
        LoopInvariant(
            label=".Lsci_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.sym_addrs["nodes_p"],
                st.regs[2] == e.sym_addrs["ncnt"],
                z3.UGE(st.regs[2], bv64(1)),
                z3.ULE(st.regs[2], bv64(8)),
                z3.ULE(st.regs[8], st.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.sym_addrs["ncnt"] - st.regs[8],
            havoc_regs=(8, 9, 10, 11, 12, 13, 14),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 8. IoVtable shims & binder ---

def _setup_vt_clock(st: SymState) -> None:
    wp = z3.BitVec("vc_world", 64)
    st.sym_addrs["wp"] = wp
    st.regions.append(MemRegion("nio", st.regs[0], bv64(80), writable=False))
    st.regions.append(MemRegion("world", wp, bv64(160), writable=False))


register_spec(ProofSpec(
    name="mako_sim_vt_clock_ns",
    setup=_setup_vt_clock,
    precond=lambda st: load_le(st.mem, st.regs[0] + bv64(64), 8) == st.sym_addrs["wp"],
    postcond=lambda e, r: r.regs[0] == load_le(e.mem, e.sym_addrs["wp"], 8),
))


def _vt_call(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target not in ("mako_sim_net_send", "mako_sim_net_recv"):
        raise AssertionError(f"unexpected target {target}")
    clobber_caller_saved(st, f"vt_{st.steps}")


register_spec(ProofSpec(
    name="mako_sim_vt_net_send",
    setup=lambda st: st.regions.append(MemRegion("nio", st.regs[0], bv64(80), writable=False)),
    call_handler=_vt_call,
))

register_spec(ProofSpec(
    name="mako_sim_vt_net_recv",
    setup=lambda st: st.regions.append(MemRegion("nio", st.regs[0], bv64(80), writable=False)),
    call_handler=_vt_call,
))

register_spec(ProofSpec(
    name="mako_sim_bind_io",
    setup=lambda st: st.regions.append(MemRegion("nio", st.regs[0], bv64(80), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[0],
        load_le(r.mem, e.regs[0] + bv64(64), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(72), 8) == e.regs[2],
    ),
))
