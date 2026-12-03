"""100% formal machine-code proofs for src/consensus/sequencer/sequencer.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_SEQ_SIZE = 256
_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_ENG_SIZE = 576
_IO_VT_SIZE = 64

_FORK_ACT = z3.Function("seq_fork_active", BV64, BV64, BV64, z3.BoolSort())
_IS_PARENT = z3.Function("seq_is_parent", BV64, BV64, z3.BoolSort())


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _head_monotonic(mem, eng: z3.BitVecRef) -> z3.BoolRef:
    n_uns = load_le(mem, eng + bv64(64), 8)
    n_lsf = load_le(mem, eng + bv64(192), 8)
    n_saf = load_le(mem, eng + bv64(320), 8)
    n_fin = load_le(mem, eng + bv64(448), 8)
    return z3.And(z3.ULE(n_fin, n_saf), z3.ULE(n_saf, n_lsf), z3.ULE(n_lsf, n_uns))


def _seq_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_binfo_copy80":
        check_mem_access(st, st.regs[0], _BINFO_SIZE, True, obligations, f"c80_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"c80_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c80_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_binfo_is_parent_of":
        p, c = st.regs[0], st.regs[1]
        check_mem_access(st, p, _BINFO_SIZE, False, obligations, f"bip_p_0x{st.pc:x}")
        check_mem_access(st, c, _BINFO_SIZE, False, obligations, f"bip_c_0x{st.pc:x}")
        clobber_caller_saved(st, f"bip_{st.steps}")
        st.regs[0] = z3.If(_IS_PARENT(p, c), bv64(1), bv64(0))
        return
    if target == "mako_rollup_fork_active":
        cfg, fid, ts = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"rfa_0x{st.pc:x}")
        clobber_caller_saved(st, f"rfa_{st.steps}")
        st.regs[0] = z3.If(_FORK_ACT(cfg, fid, ts), bv64(1), bv64(0))
        return
    if target == "mako_rollup_max_seq_drift":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"msd_0x{st.pc:x}")
        tag = f"msd_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_res", 64)
        return
    if target == "mako_slot_now_ns":
        check_mem_access(st, st.regs[0], _IO_VT_SIZE, False, obligations, f"now_vt_0x{st.pc:x}")
        tag = f"now_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_ns", 64)
        return
    if target == "mako_slot_phase":
        out_p = st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"sph_o_0x{st.pc:x}")
        tag = f"sph_{st.steps}"
        idx = z3.BitVec(f"{tag}_idx", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, idx, 8)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1), ret == bv64(-3)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_slot_to_ns":
        out_p = st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"s2n_o_0x{st.pc:x}")
        tag = f"s2n_{st.steps}"
        ns = z3.BitVec(f"{tag}_ns", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, ns, 8)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-2)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_seal_deadline":
        out_p = st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"sdl_o_0x{st.pc:x}")
        tag = f"sdl_{st.steps}"
        dl = z3.BitVec(f"{tag}_dl", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, dl, 8)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-2)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_time_ns_to_ms":
        tag = f"n2m_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_ms", 64)
        return
    if target == "mako_seq_select_l1_origin":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"slo_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _RCFG_SIZE, False, obligations, f"slo_c_0x{st.pc:x}")
        out_p = st.regs[4]
        check_mem_access(st, out_p, 8, True, obligations, f"slo_o_0x{st.pc:x}")
        tag = f"slo_{st.steps}"
        ntp = z3.BitVec(f"{tag}_ntp", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, ntp, 8)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_engine_begin_build":
        check_mem_access(st, st.regs[0], _ENG_SIZE, True, obligations, f"ebb_e_0x{st.pc:x}")
        tag = f"ebb_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_engine_finish_payload":
        eng = st.regs[0]
        check_mem_access(st, eng, _ENG_SIZE, True, obligations, f"efp_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, f"efp_b_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append(
            (f"efp_inv_pre_0x{st.pc:x}", z3.Implies(pcond, _head_monotonic(st.mem, eng)))
        )
        tag = f"efp_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_seq_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True),
        MemRegion("l1", st.regs[1], bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[1], bv64(_BINFO_SIZE)))


def _post_seq_init(e: SymState, r: SymState) -> z3.BoolRef:
    s = e.regs[0]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, s + bv64(160), 8) == bv64(0),
        load_le(r.mem, s + bv64(168), 8) == e.regs[2],
        load_le(r.mem, s + bv64(192), 8) == bv64(1),
    )


def _setup_select_origin(st: SymState) -> None:
    st.regions.extend([
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True),
        MemRegion("cfg", st.regs[3], bv64(_RCFG_SIZE), writable=False),
        MemRegion("out_ntp", st.regs[4], bv64(8), writable=True),
    ])
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[3], bv64(_RCFG_SIZE)))
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[4], bv64(8)))
    st.path_conds.append(_disjoint_dyn(st.regs[3], bv64(_RCFG_SIZE), st.regs[4], bv64(8)))


def _setup_tick_build(st: SymState) -> None:
    st.regions.extend([
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True),
        MemRegion("eng", st.regs[1], bv64(_ENG_SIZE), writable=True),
        MemRegion("vt", st.regs[2], bv64(_IO_VT_SIZE), writable=False),
        MemRegion("cfg", st.regs[3], bv64(_RCFG_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[1], bv64(_ENG_SIZE)))
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[2], bv64(_IO_VT_SIZE)))
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[3], bv64(_RCFG_SIZE)))


def _setup_handover(st: SymState) -> None:
    st.regions.extend([
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True),
        MemRegion("eng", st.regs[1], bv64(_ENG_SIZE), writable=True),
        MemRegion("blk", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[1], bv64(_ENG_SIZE)))
    st.path_conds.append(
        _disjoint_dyn(st.regs[0], bv64(_SEQ_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
    )
    st.path_conds.append(
        _disjoint_dyn(st.regs[1], bv64(_ENG_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
    )


register_spec(ProofSpec(
    name="mako_seq_init",
    setup=_setup_seq_init,
    call_handler=_seq_call_handler,
    postcond=_post_seq_init,
))
register_spec(ProofSpec(
    name="mako_seq_start",
    setup=lambda st: st.regions.append(
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        z3.Implies(
            load_le(e.mem, e.regs[0] + bv64(192), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(192), 8) == bv64(1),
        ),
    ),
))
register_spec(ProofSpec(
    name="mako_seq_stop",
    setup=lambda st: st.regions.append(
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(192), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(200), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_seq_set_next_l1",
    setup=_setup_seq_init,
    call_handler=_seq_call_handler,
    postcond=lambda e, r: z3.If(
        _IS_PARENT(e.regs[0], e.regs[1]),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, e.regs[0] + bv64(160), 8) == bv64(1)),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_seq_select_l1_origin",
    setup=_setup_select_origin,
    call_handler=_seq_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-13)),
))
register_spec(ProofSpec(
    name="mako_seq_should_seal",
    setup=lambda st: st.regions.extend([
        MemRegion("seq", st.regs[0], bv64(_SEQ_SIZE), writable=False),
        MemRegion("vt", st.regs[1], bv64(_IO_VT_SIZE), writable=False),
    ]),
    call_handler=_seq_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
register_spec(ProofSpec(
    name="mako_seq_tick_build",
    setup=_setup_tick_build,
    call_handler=_seq_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(-1),
        r.regs[0] == bv64(-2),
        r.regs[0] == bv64(-3),
        r.regs[0] == bv64(-13),
    ),
))
register_spec(ProofSpec(
    name="mako_seq_seal_and_handover",
    setup=_setup_handover,
    precond=lambda st: _head_monotonic(st.mem, st.regs[1]),
    call_handler=_seq_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-13)),
        _head_monotonic(r.mem, e.regs[1]),
        z3.Implies(
            load_le(e.mem, e.regs[0] + bv64(192), 8) == bv64(2),
            load_le(r.mem, e.regs[0] + bv64(192), 8) == bv64(1),
        ),
    ),
))
