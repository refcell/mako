"""100% formal machine-code proofs for src/consensus/derive/stages1_3.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_BINFO_SIZE = 80
_RCFG_SIZE = 320
_L1TRAV_SIZE = 112
_L1RET_SIZE = 112
_FRAME_SIZE = 40
_FQ_CAP = 64
_FQ_SIZE = 2584

_IS_PARENT = z3.Function("binfo_is_parent_fn", BV64, BV64, z3.BoolSort())
_FORK_ACT = z3.Function("derive_fork_active_fn", BV64, BV64, BV64, z3.BoolSort())


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _saved(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, rg in enumerate(regs):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[rg])
    return z3.And(*eqs)


def _setup_copy80(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_BINFO_SIZE), writable=True),
        MemRegion("src", st.regs[1], bv64(_BINFO_SIZE), writable=False),
    ])


def _post_copy80(e: SymState, r: SymState) -> z3.BoolRef:
    d, s = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, d) == load_u256_le(e.mem, s),
        load_u256_le(r.mem, d + bv64(32)) == load_u256_le(e.mem, s + bv64(32)),
        load_le(r.mem, d + bv64(64), 8) == load_le(e.mem, s + bv64(64), 8),
        load_le(r.mem, d + bv64(72), 8) == load_le(e.mem, s + bv64(72), 8),
    )


def _derive_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_binfo_copy80":
        check_mem_access(st, st.regs[0], _BINFO_SIZE, True, obligations, f"c80_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"c80_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"c80_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_batch_copy40":
        check_mem_access(st, st.regs[0], _FRAME_SIZE, True, obligations, f"c40_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FRAME_SIZE, False, obligations, f"c40_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"c40_{st.steps}")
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
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"rfa_cfg_0x{st.pc:x}")
        clobber_caller_saved(st, f"rfa_{st.steps}")
        st.regs[0] = z3.If(_FORK_ACT(cfg, fid, ts), bv64(1), bv64(0))
        return
    if target == "mako_fq_drop_tail_ch":
        w = st.regs[1]
        tag = f"fqdt_{st.steps}"
        nw = z3.BitVec(f"{tag}_nw", 64)
        st.path_conds.append(z3.ULE(nw, w))
        clobber_caller_saved(st, tag)
        st.regs[0] = nw
        return
    if target == "mako_frame_parse_v0":
        out_p, max_f = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, _FQ_CAP * _FRAME_SIZE, True, obligations, f"pv0_o_0x{st.pc:x}")
        tag = f"pv0_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, max_f))
        err = z3.Or(ret == bv64(-4), ret == bv64(-16), ret == bv64(-1), ret == bv64(-14))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_fq_prune_holocene":
        fq_p = st.regs[0]
        check_mem_access(st, fq_p, _FQ_SIZE, True, obligations, f"fqph_0x{st.pc:x}")
        tag = f"fqph_{st.steps}"
        nlen = z3.BitVec(f"{tag}_len", 64)
        st.path_conds.append(z3.ULE(nlen, bv64(_FQ_CAP)))
        st.mem = store_le(st.mem, fq_p + bv64(0), bv64(0), 8).store(fq_p + bv64(8), nlen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = nlen
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_trav_reset(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(_L1TRAV_SIZE), writable=True),
        MemRegion("origin", st.regs[1], bv64(_BINFO_SIZE), writable=False),
        MemRegion("cfg", st.regs[2], bv64(_RCFG_SIZE), writable=False),
    ])


def _pre_trav_reset(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint_dyn(st.regs[0], bv64(_L1TRAV_SIZE), st.regs[1], bv64(_BINFO_SIZE)),
        _disjoint_dyn(st.regs[0], bv64(_L1TRAV_SIZE), st.regs[2], bv64(_RCFG_SIZE)),
    )


def _post_trav_reset(e: SymState, r: SymState) -> z3.BoolRef:
    st_p, org, cfg = e.regs[0], e.regs[1], e.regs[2]
    ts = load_le(e.mem, org + bv64(72), 8)
    hol = z3.If(_FORK_ACT(cfg, bv64(7), ts), bv64(1), bv64(0))
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, st_p + bv64(80), 8) == bv64(0),
        load_le(r.mem, st_p + bv64(88), 8) == bv64(1),
        load_le(r.mem, st_p + bv64(96), 8) == hol,
    )


def _setup_trav_next(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(_L1TRAV_SIZE), writable=True),
        MemRegion("out", st.regs[1], bv64(_BINFO_SIZE), writable=True),
    ])


def _post_trav_next(e: SymState, r: SymState) -> z3.BoolRef:
    st_p = e.regs[0]
    done = load_le(e.mem, st_p + bv64(80), 8)
    has = load_le(e.mem, st_p + bv64(88), 8)
    eof = z3.Or(has == bv64(0), done != bv64(0))
    return z3.If(
        eof,
        r.regs[0] == bv64(-13),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, st_p + bv64(80), 8) == bv64(1)),
    )


def _post_trav_advance(e: SymState, r: SymState) -> z3.BoolRef:
    st_p, nxt, cfg = e.regs[0], e.regs[1], e.regs[2]
    has = load_le(e.mem, st_p + bv64(88), 8)
    prev_hol = load_le(e.mem, st_p + bv64(96), 8)
    nxt_ts = load_le(e.mem, nxt + bv64(72), 8)
    nxt_hol = _FORK_ACT(cfg, bv64(7), nxt_ts)
    hol_act = z3.And(prev_hol == bv64(0), nxt_hol)
    ok_state = z3.And(
        r.regs[0] == z3.If(hol_act, bv64(1), bv64(0)),
        load_le(r.mem, st_p + bv64(80), 8) == bv64(0),
        load_le(r.mem, st_p + bv64(96), 8) == z3.If(nxt_hol, bv64(1), bv64(0)),
    )
    return z3.If(
        has == bv64(0),
        r.regs[0] == bv64(-13),
        z3.If(_IS_PARENT(st_p, nxt), ok_state, r.regs[0] == bv64(-1)),
    )


def _setup_filter_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("from", st.regs[0], bv64(20), writable=False),
        MemRegion("to", st.regs[1], bv64(20), writable=False),
        MemRegion("batcher", st.regs[3], bv64(20), writable=False),
        MemRegion("inbox", st.regs[4], bv64(20), writable=False),
    ])


def _eq20(mem, a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(mem, a, 8) == load_le(mem, b, 8),
        load_le(mem, a + bv64(8), 8) == load_le(mem, b + bv64(8), 8),
        load_le(mem, a + bv64(16), 4) == load_le(mem, b + bv64(16), 4),
    )


def _post_filter_tx(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(
        e.regs[2] != bv64(0),
        _eq20(e.mem, e.regs[0], e.regs[3]),
        _eq20(e.mem, e.regs[1], e.regs[4]),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _setup_ret_open(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(_L1RET_SIZE), writable=True),
        MemRegion("blk", st.regs[1], bv64(_BINFO_SIZE), writable=False),
    ])


def _post_ret_open(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, p + bv64(80), 8) == bv64(1),
        load_le(r.mem, p + bv64(88), 8) == bv64(0),
        load_le(r.mem, p + bv64(96), 8) == bv64(0),
        load_le(r.mem, p + bv64(104), 8) == bv64(0),
    )


def _post_ret_clear(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, p + bv64(80), 8) == bv64(0),
        load_le(r.mem, p + bv64(88), 8) == bv64(0),
        load_le(r.mem, p + bv64(96), 8) == bv64(0),
        load_le(r.mem, p + bv64(104), 8) == bv64(0),
    )


def _setup_fq_pop(st: SymState) -> None:
    st.regions.extend([
        MemRegion("fq", st.regs[0], bv64(_FQ_SIZE), writable=True),
        MemRegion("out", st.regs[1], bv64(_FRAME_SIZE), writable=True),
    ])


def _post_fq_pop(e: SymState, r: SymState) -> z3.BoolRef:
    fq = e.regs[0]
    head = load_le(e.mem, fq + bv64(0), 8)
    qlen = load_le(e.mem, fq + bv64(8), 8)
    empty = z3.Or(z3.UGE(head, qlen), z3.UGE(head, bv64(_FQ_CAP)))
    nhead = load_le(r.mem, fq + bv64(0), 8)
    nlen = load_le(r.mem, fq + bv64(8), 8)
    return z3.If(
        empty,
        z3.And(r.regs[0] == bv64(-13), nhead == bv64(0), nlen == bv64(0)),
        z3.And(r.regs[0] == bv64(0), z3.ULE(nhead, nlen)),
    )


def _fqdt_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == bv64(_FRAME_SIZE),
        z3.ULE(st.regs[1], e.regs[1]),
        st.mem.eq_mem(e.mem),
    )


def _fqph_inv(e: SymState, st: SymState) -> z3.BoolRef:
    fq, qlen = e.regs[0], st.regs[21]
    w, r_idx = st.regs[22], st.regs[23]
    return z3.And(
        _saved(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == fq,
        st.regs[20] == fq + bv64(24),
        z3.UGE(qlen, bv64(2)),
        z3.ULE(qlen, bv64(_FQ_CAP)),
        z3.ULE(w, r_idx),
        z3.ULE(r_idx, qlen),
    )


def _setup_fq_load(st: SymState) -> None:
    st.regions.extend([
        MemRegion("fq", st.regs[0], bv64(_FQ_SIZE), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
        MemRegion("cfg", st.regs[3], bv64(_RCFG_SIZE), writable=False),
    ])


def _pre_fq_load(st: SymState) -> z3.BoolRef:
    head = load_le(st.mem, st.regs[0] + bv64(0), 8)
    qlen = load_le(st.mem, st.regs[0] + bv64(8), 8)
    return z3.And(
        z3.ULE(head, qlen),
        z3.ULE(qlen, bv64(_FQ_CAP)),
        _disjoint_dyn(st.regs[0], bv64(_FQ_SIZE), st.regs[1], st.regs[2]),
        _disjoint_dyn(st.regs[0], bv64(_FQ_SIZE), st.regs[3], bv64(_RCFG_SIZE)),
    )


register_spec(ProofSpec(
    name="mako_binfo_copy80",
    setup=_setup_copy80,
    postcond=_post_copy80,
))
register_spec(ProofSpec(
    name="mako_l1trav_reset",
    setup=_setup_trav_reset,
    precond=_pre_trav_reset,
    call_handler=_derive_call_handler,
    postcond=_post_trav_reset,
))
register_spec(ProofSpec(
    name="mako_l1trav_next_block",
    setup=_setup_trav_next,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_L1TRAV_SIZE), st.regs[1], bv64(_BINFO_SIZE)),
    call_handler=_derive_call_handler,
    postcond=_post_trav_next,
))
register_spec(ProofSpec(
    name="mako_l1trav_advance",
    setup=_setup_trav_reset,
    precond=_pre_trav_reset,
    call_handler=_derive_call_handler,
    postcond=_post_trav_advance,
))
register_spec(ProofSpec(
    name="mako_l1ret_filter_tx",
    setup=_setup_filter_tx,
    postcond=_post_filter_tx,
))
register_spec(ProofSpec(
    name="mako_l1ret_open_block",
    setup=_setup_ret_open,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_L1RET_SIZE), st.regs[1], bv64(_BINFO_SIZE)),
    call_handler=_derive_call_handler,
    postcond=_post_ret_open,
))
register_spec(ProofSpec(
    name="mako_l1ret_clear",
    setup=lambda st: st.regions.append(
        MemRegion("st", st.regs[0], bv64(_L1RET_SIZE), writable=True)
    ),
    postcond=_post_ret_clear,
))
register_spec(ProofSpec(
    name="mako_fq_init",
    setup=lambda st: st.regions.append(MemRegion("fq", st.regs[0], bv64(_FQ_SIZE), writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_fq_pop",
    setup=_setup_fq_pop,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_FQ_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    call_handler=_derive_call_handler,
    postcond=_post_fq_pop,
))
register_spec(ProofSpec(
    name="mako_fq_drop_tail_ch",
    setup=lambda st: st.regions.append(
        MemRegion("frames", st.regs[0], bv64(_FQ_CAP * _FRAME_SIZE), writable=False)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(_FQ_CAP)),
    loops=(
        LoopInvariant(
            label=".Lfqdt_loop",
            invariant=_fqdt_inv,
            variant=lambda e, st: st.regs[1],
            havoc_regs=(1, 5, 6, 7, 8),
        ),
    ),
    postcond=lambda e, r: z3.And(z3.ULE(r.regs[0], e.regs[1]), r.mem.eq_mem(e.mem)),
))
register_spec(ProofSpec(
    name="mako_fq_prune_holocene",
    setup=lambda st: st.regions.append(MemRegion("fq", st.regs[0], bv64(_FQ_SIZE), writable=True)),
    call_handler=_derive_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfqph_loop",
            invariant=_fqph_inv,
            variant=lambda e, st: st.regs[21] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Implies(
        z3.ULE(load_le(e.mem, e.regs[0] + bv64(8), 8), bv64(_FQ_CAP)),
        z3.ULE(r.regs[0], bv64(_FQ_CAP)),
    ),
))
register_spec(ProofSpec(
    name="mako_fq_load_v0",
    setup=_setup_fq_load,
    precond=_pre_fq_load,
    call_handler=_derive_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_FQ_CAP)),
))
