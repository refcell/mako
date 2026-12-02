"""100% formal machine-code proofs for src/consensus/protocol/types.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_BINFO_SIZE = 80
_EPOCH_SIZE = 40
_L2BINFO_SIZE = 128
_SYSCFG_SIZE = 160
_RCFG_SIZE = 320

# Compositional uninterpreted summaries for already-proved leaf predicates.
_TS_REACHED = z3.Function("fork_ts_reached", BV64, BV64, z3.BoolSort())
_FORK_ACTIVE = z3.Function("rollup_fork_active", BV64, BV64, BV64, z3.BoolSort())


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _fork_active_cascading_spec(
    mem, cfg: z3.BitVecRef, fork_id: z3.BitVecRef, ts: z3.BitVecRef
) -> z3.BoolRef:
    """Exact mathematical specification of OP Stack cascading fork activation."""
    slot_active = []
    for k in range(1, 10):
        off = 144 + (k - 1) * 8
        ft = load_le(mem, cfg + bv64(off), 8)
        slot_active.append(_TS_REACHED(ft, ts))

    denim_t = load_le(mem, cfg + bv64(216), 8)
    denim_act = _TS_REACHED(denim_t, ts)

    res = z3.BoolVal(False)
    res = z3.If(fork_id == bv64(10), denim_act, res)
    for fid in range(9, 0, -1):
        casc = z3.Or(*slot_active[fid - 1 :])
        res = z3.If(fork_id == bv64(fid), casc, res)
    res = z3.If(fork_id == bv64(0), z3.BoolVal(True), res)
    return res


def _setup_binfo_parent(st: SymState) -> None:
    st.regions.extend([
        MemRegion("parent", st.regs[0], bv64(_BINFO_SIZE), writable=False),
        MemRegion("child", st.regs[1], bv64(_BINFO_SIZE), writable=False),
    ])


def _post_binfo_parent(e: SymState, r: SymState) -> z3.BoolRef:
    p_num = load_le(e.mem, e.regs[0] + bv64(64), 8)
    c_num = load_le(e.mem, e.regs[1] + bv64(64), 8)
    p_hash = load_u256_le(e.mem, e.regs[0] + bv64(0))
    c_phash = load_u256_le(e.mem, e.regs[1] + bv64(32))
    is_p = z3.And(p_num != bv64(-1), p_num + bv64(1) == c_num, p_hash == c_phash)
    return z3.And(r.regs[0] == z3.If(is_p, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _setup_binfo_to_epoch(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_EPOCH_SIZE), writable=True),
        MemRegion("src", st.regs[1], bv64(_BINFO_SIZE), writable=False),
    ])


def _post_binfo_to_epoch(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == load_le(e.mem, e.regs[1] + bv64(64), 8),
    )


def _setup_l2_genesis(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_L2BINFO_SIZE), writable=True),
        MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
    ])


def _post_l2_genesis(e: SymState, r: SymState) -> z3.BoolRef:
    d, c = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, d + bv64(0)) == load_u256_le(e.mem, c + bv64(40)),
        load_u256_le(r.mem, d + bv64(32)) == z3.BitVecVal(0, 256),
        load_le(r.mem, d + bv64(64), 8) == load_le(e.mem, c + bv64(72), 8),
        load_le(r.mem, d + bv64(72), 8) == load_le(e.mem, c + bv64(80), 8),
        load_u256_le(r.mem, d + bv64(80)) == load_u256_le(e.mem, c + bv64(0)),
        load_le(r.mem, d + bv64(112), 8) == load_le(e.mem, c + bv64(32), 8),
        load_le(r.mem, d + bv64(120), 8) == bv64(0),
    )


def _post_fork_ts_reached(e: SymState, r: SymState) -> z3.BoolRef:
    ft, ts = e.regs[0], e.regs[1]
    ok = z3.And(ft != bv64(-1), z3.UGE(ts, ft))
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _ts_reached_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_fork_ts_reached":
        raise AssertionError(f"unexpected call target {target}")
    ft, ts = st.regs[0], st.regs[1]
    clobber_caller_saved(st, f"tsr_{st.steps}")
    st.regs[0] = z3.If(_TS_REACHED(ft, ts), bv64(1), bv64(0))


def _setup_rcfg(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_RCFG_SIZE), writable=False))


def _post_fork_active(e: SymState, r: SymState) -> z3.BoolRef:
    act = _fork_active_cascading_spec(e.mem, e.regs[0], e.regs[1], e.regs[2])
    return r.regs[0] == z3.If(act, bv64(1), bv64(0))


def _fork_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_rollup_fork_active":
        raise AssertionError(f"unexpected call target {target}")
    cfg, fid, ts = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"fork_cfg_0x{st.pc:x}")
    clobber_caller_saved(st, f"fork_{st.steps}")
    st.regs[0] = z3.If(_FORK_ACTIVE(cfg, fid, ts), bv64(1), bv64(0))


def _post_max_seq_drift(e: SymState, r: SymState) -> z3.BoolRef:
    cfg, ts = e.regs[0], e.regs[1]
    denim = _FORK_ACTIVE(cfg, bv64(10), ts)
    fjord = _FORK_ACTIVE(cfg, bv64(5), ts)
    base = load_le(e.mem, cfg + bv64(96), 8)
    expected = z3.If(denim, bv64(21600), z3.If(fjord, bv64(1800), base))
    return r.regs[0] == expected


def _post_channel_timeout(e: SymState, r: SymState) -> z3.BoolRef:
    cfg, ts = e.regs[0], e.regs[1]
    granite = _FORK_ACTIVE(cfg, bv64(6), ts)
    t_base = load_le(e.mem, cfg + bv64(112), 8)
    t_gran = load_le(e.mem, cfg + bv64(120), 8)
    return r.regs[0] == z3.If(granite, t_gran, t_base)


def _post_max_rlp_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    fjord = _FORK_ACTIVE(e.regs[0], bv64(5), e.regs[1])
    return r.regs[0] == z3.If(fjord, bv64(100_000_000), bv64(10_000_000))


def _setup_ecotone_scalar(st: SymState) -> None:
    st.regions.append(MemRegion("scalar", st.regs[0], bv64(32), writable=False))


def _post_ecotone_scalar(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    ver = load_le(e.mem, p, 1)
    z1_24 = z3.And(*[load_le(e.mem, p + bv64(i), 1) == z3.BitVecVal(0, 8) for i in range(1, 24)])
    z24_28 = z3.And(*[load_le(e.mem, p + bv64(i), 1) == z3.BitVecVal(0, 8) for i in range(24, 28)])
    ok = z3.Or(
        z3.And(ver == z3.BitVecVal(0, 8), z1_24, z24_28),
        z3.And(ver == z3.BitVecVal(1, 8), z1_24),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(0), bv64(-1)), r.mem.eq_mem(e.mem))


def _setup_eip1559(st: SymState) -> None:
    st.regions.extend([
        MemRegion("sc", st.regs[0], bv64(_SYSCFG_SIZE), writable=False),
        MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
        MemRegion("out", st.regs[4], bv64(8), writable=True),
    ])


def _pre_eip1559(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[4], 8, st.regs[0], _SYSCFG_SIZE),
        _disjoint(st.regs[4], 8, st.regs[1], _RCFG_SIZE),
    )


def _be32_bytes(v32: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v32),
        z3.Extract(15, 8, v32),
        z3.Extract(23, 16, v32),
        z3.Extract(31, 24, v32),
    )


def _post_eip1559(e: SymState, r: SymState) -> z3.BoolRef:
    sc, cfg, p_ts, n_ts, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    h_next = _FORK_ACTIVE(cfg, bv64(7), n_ts)
    h_parent = _FORK_ACTIVE(cfg, bv64(7), p_ts)
    flags = load_le(e.mem, sc + bv64(84), 4)
    has_flag = (flags & z3.BitVecVal(4, 32)) != z3.BitVecVal(0, 32)
    denom = load_le(e.mem, sc + bv64(112), 4)
    elastic = load_le(e.mem, sc + bv64(116), 4)
    out_lo = load_le(r.mem, out + bv64(0), 4)
    out_hi = load_le(r.mem, out + bv64(4), 4)
    zero_out = z3.And(out_lo == z3.BitVecVal(0, 32), out_hi == z3.BitVecVal(0, 32))
    be_out = z3.And(out_lo == _be32_bytes(denom), out_hi == _be32_bytes(elastic))
    return z3.And(
        r.regs[0] == z3.If(h_next, bv64(1), bv64(0)),
        z3.Implies(h_next, z3.If(z3.And(h_parent, has_flag), be_out, zero_out)),
    )


register_spec(ProofSpec(
    name="mako_binfo_is_parent_of",
    setup=_setup_binfo_parent,
    postcond=_post_binfo_parent,
))
register_spec(ProofSpec(
    name="mako_binfo_to_epoch",
    setup=_setup_binfo_to_epoch,
    precond=lambda st: _disjoint(st.regs[0], _EPOCH_SIZE, st.regs[1], _BINFO_SIZE),
    postcond=_post_binfo_to_epoch,
))
register_spec(ProofSpec(
    name="mako_l2binfo_from_genesis",
    setup=_setup_l2_genesis,
    precond=lambda st: _disjoint(st.regs[0], _L2BINFO_SIZE, st.regs[1], _RCFG_SIZE),
    postcond=_post_l2_genesis,
))
register_spec(ProofSpec(
    name="mako_fork_ts_reached",
    postcond=_post_fork_ts_reached,
))
register_spec(ProofSpec(
    name="mako_rollup_fork_active",
    setup=_setup_rcfg,
    call_handler=_ts_reached_handler,
    postcond=_post_fork_active,
))
register_spec(ProofSpec(
    name="mako_rollup_max_seq_drift",
    setup=_setup_rcfg,
    call_handler=_fork_call_handler,
    postcond=_post_max_seq_drift,
))
register_spec(ProofSpec(
    name="mako_rollup_channel_timeout",
    setup=_setup_rcfg,
    call_handler=_fork_call_handler,
    postcond=_post_channel_timeout,
))
register_spec(ProofSpec(
    name="mako_rollup_max_rlp_bytes",
    setup=_setup_rcfg,
    call_handler=_fork_call_handler,
    postcond=_post_max_rlp_bytes,
))
register_spec(ProofSpec(
    name="mako_syscfg_check_ecotone_scalar",
    setup=_setup_ecotone_scalar,
    postcond=_post_ecotone_scalar,
))
register_spec(ProofSpec(
    name="mako_syscfg_eip1559_params",
    setup=_setup_eip1559,
    precond=_pre_eip1559,
    call_handler=_fork_call_handler,
    postcond=_post_eip1559,
))
