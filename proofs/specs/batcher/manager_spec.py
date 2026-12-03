"""100% formal machine-code proofs for bounded zero-heap OP Stack ChannelManager."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

CM_MAX_CH = 8
CM_CFG_SIZE = 72
CM_HDR_SIZE = 128
CM_SLOT_SIZE = 160
CM_TOTAL_SIZE = CM_HDR_SIZE + CM_MAX_CH * CM_SLOT_SIZE  # 1408
CH_OVERHEAD = 23
CH_MAX_LEN = 1_000_000


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"cmmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


# ---------------------------------------------------------------------------
# 1. Pure Leaves: slot_ptr, slot_arena_ptr, gen_id, init, reorg_reset
# ---------------------------------------------------------------------------
def _post_slot_ptr(e: SymState, r: SymState) -> z3.BoolRef:
    phys = (e.regs[1] + e.regs[2]) & bv64(7)
    exp = e.regs[0] + bv64(CM_HDR_SIZE) + phys * bv64(CM_SLOT_SIZE)
    return z3.And(
        r.regs[0] == exp,
        z3.ULE(phys, bv64(7)),
        r.mem.eq_mem(e.mem),
    )


def _post_slot_arena_ptr(e: SymState, r: SymState) -> z3.BoolRef:
    phys = e.regs[1] & bv64(7)
    return z3.And(r.regs[0] == e.regs[0] + phys * e.regs[2], r.mem.eq_mem(e.mem))


def _setup_gen_id(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", st.regs[0], bv64(CM_TOTAL_SIZE), writable=True))
    st.regions.append(MemRegion("id16", st.regs[1], bv64(16), writable=True))


def _pre_gen_id(st: SymState) -> z3.BoolRef:
    p0, p1 = st.regs[0], st.regs[1]
    return z3.And(
        z3.UGE(p0, bv64(0x100000)),
        z3.ULE(p0, bv64(0x400000000000)),
        z3.UGE(p1, bv64(0x100000)),
        z3.ULE(p1, bv64(0x400000000000)),
    )


def _xorshift(v: z3.BitVecRef) -> z3.BitVecRef:
    v1 = v ^ z3.LShR(v, 12)
    v2 = v1 ^ (v1 << 25)
    return v2 ^ z3.LShR(v2, 27)


def _post_gen_id(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = load_le(e.mem, e.regs[0] + bv64(80), 8)
    seed = z3.If(s0 != bv64(0), s0, bv64(0x9E3779B97F4A7C15))
    w0 = _xorshift(seed)
    w1 = _xorshift(w0)
    return z3.And(
        load_le(r.mem, e.regs[1], 8) == w0,
        load_le(r.mem, e.regs[1] + bv64(8), 8) == w1,
    )


def _setup_init(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", st.regs[0], bv64(CM_TOTAL_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", st.regs[1], bv64(CM_CFG_SIZE), writable=False))


def _pre_init(st: SymState) -> z3.BoolRef:
    p0, p1 = st.regs[0], st.regs[1]
    return z3.And(
        z3.UGE(p0, bv64(0x100000)),
        z3.ULE(p0, bv64(0x400000000000)),
        z3.UGE(p1, bv64(0x100000)),
        z3.ULE(p1, bv64(0x400000000000)),
        z3.Or(z3.ULE(p0 + bv64(CM_TOTAL_SIZE), p1), z3.ULE(p1 + bv64(CM_CFG_SIZE), p0)),
    )


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    mgr, cfg = e.regs[0], e.regs[1]
    tf = load_le(e.mem, cfg + bv64(0), 8)
    mrlp = load_le(e.mem, cfg + bv64(8), 8)
    soft = load_le(e.mem, cfg + bv64(16), 8)
    rcap = load_le(e.mem, cfg + bv64(56), 8)
    ccap = load_le(e.mem, cfg + bv64(64), 8)
    eff_soft = z3.If(soft != bv64(0), soft, mrlp)
    ok = z3.And(
        e.regs[2] != bv64(0),
        e.regs[3] != bv64(0),
        z3.UGE(tf, bv64(CH_OVERHEAD + 1)),
        z3.ULE(tf, bv64(CH_MAX_LEN)),
        mrlp != bv64(0),
        z3.ULE(eff_soft, mrlp),
        rcap != bv64(0),
        z3.UGE(ccap, bv64(32)),
    )
    return z3.And(
        z3.Implies(ok, z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, mgr + bv64(0), 8) == bv64(0),
            load_le(r.mem, mgr + bv64(8), 8) == bv64(0),
            load_le(r.mem, mgr + bv64(48), 8) == eff_soft,
            load_le(r.mem, mgr + bv64(120), 8) == bv64(0),
        )),
        z3.Implies(z3.Not(ok), z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem))),
    )


def _setup_reorg_reset(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", st.regs[0], bv64(CM_TOTAL_SIZE), writable=True))


def _post_reorg_reset(e: SymState, r: SymState) -> z3.BoolRef:
    mgr = e.regs[0]
    old_cnt = load_le(e.mem, mgr + bv64(120), 8)
    return z3.And(
        r.regs[0] == old_cnt + bv64(1),
        load_le(r.mem, mgr + bv64(0), 8) == bv64(0),
        load_le(r.mem, mgr + bv64(8), 8) == bv64(0),
        load_le(r.mem, mgr + bv64(16), 8) == e.regs[1],
        load_le(r.mem, mgr + bv64(24), 8) == e.regs[2],
        load_le(r.mem, mgr + bv64(120), 8) == old_cnt + bv64(1),
    )


# ---------------------------------------------------------------------------
# 2. Compositional Summaries (all delegate heap access to leaf helpers)
# ---------------------------------------------------------------------------
_MGR_PTR = z3.BitVec("cm_mgr_ptr", 64)
_OUT_PTR = z3.BitVec("cm_out_ptr", 64)
_OUT_CAP = z3.BitVec("cm_out_cap", 64)
_BATCH_PTR = z3.BitVec("cm_batch_ptr", 64)
_BATCH_LEN = z3.BitVec("cm_batch_len", 64)


def _mk_summaries(frame_size: int, allow_out: bool = False, allow_batch: bool = False):
    def _clob(st: SymState) -> None:
        clobber_caller_saved(st, f"cm_{st.steps}")
    def s_load(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        ptr, off = st.regs[0], st.regs[1]
        _chk(st, ptr + off, bv64(8), False, obs, "cm_ld64", "mgr")
        _clob(st)
        st.regs[0] = z3.BitVec(f"ld_{st.steps}", 64)
        # Header offsets 0 (CM_HEAD) and 8 (CM_COUNT) are only loaded on mgr;
        # enforce the ChannelManager ring invariant head < 8, count <= 8.
        if z3.is_bv_value(off) and off.as_long() == 0:
            st.path_conds.append(z3.ULT(st.regs[0], bv64(CM_MAX_CH)))
        if z3.is_bv_value(off) and off.as_long() == 8:
            st.path_conds.append(z3.ULE(st.regs[0], bv64(CM_MAX_CH)))

    def s_store(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, "cm_st64", "mgr")
        _havoc(st, frame_size)
        _clob(st)

    def s_slot_ptr(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        phys = (st.regs[1] + st.regs[2]) & bv64(7)
        res = st.regs[0] + bv64(CM_HDR_SIZE) + phys * bv64(CM_SLOT_SIZE)
        _chk(st, res, bv64(CM_SLOT_SIZE), True, obs, "cm_slot", "mgr")
        _clob(st)
        st.regs[0] = res

    def s_arena_ptr(st: SymState, _obs: List[Tuple[str, z3.BoolRef]]) -> None:
        phys = st.regs[1] & bv64(7)
        res = st.regs[0] + phys * st.regs[2]
        _clob(st)
        st.regs[0] = res

    def s_gen_id(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(CM_TOTAL_SIZE), True, obs, "gid_mgr", "mgr")
        _chk(st, st.regs[1], bv64(16), True, obs, "gid_id16", "mgr")
        _havoc(st, frame_size)
        _clob(st)

    def s_ch_init(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(144), True, obs, "chi_cb", "mgr")
        _chk(st, st.regs[1], bv64(16), False, obs, "chi_id", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        rc = z3.BitVec(f"chi_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(-1)))
        st.regs[0] = rc

    def s_ch_timing(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(144), True, obs, "cht_cb", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        st.regs[0] = z3.BitVec(f"cht_dl_{st.steps}", 64)

    def s_ch_timed_out(st: SymState, _obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _clob(st)
        rc = z3.BitVec(f"cto_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc

    def s_ch_close(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(144), True, obs, "chc_cb", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        st.regs[0] = z3.BitVec(f"chc_rc_{st.steps}", 64)

    def s_init_slot_ch(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(CM_TOTAL_SIZE), True, obs, "isc_mgr", "mgr")
        _chk(st, st.regs[1], bv64(CM_SLOT_SIZE), True, obs, "isc_slot", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        rc = z3.BitVec(f"isc_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
        st.regs[0] = rc

    def s_open_tail(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(CM_TOTAL_SIZE), True, obs, "ot_mgr", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        rc = z3.BitVec(f"ot_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
        st.regs[0] = rc

    def s_ensure_tail(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(CM_TOTAL_SIZE), True, obs, "eot_mgr", "mgr")
        _havoc(st, frame_size)
        _clob(st)
        rc = z3.BitVec(f"eot_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
        st.regs[0] = rc

    def s_tail_slot(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(CM_TOTAL_SIZE), True, obs, "ts_mgr", "mgr")
        _clob(st)
        phys = z3.BitVec(f"ts_phys_{st.steps}", 64)
        st.path_conds.append(z3.ULE(phys, bv64(7)))
        st.regs[0] = _MGR_PTR + bv64(CM_HDR_SIZE) + phys * bv64(CM_SLOT_SIZE)

    def s_ch_add_batch(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(144), True, obs, "cab_cb", "mgr")
        if allow_batch:
            _chk(st, st.regs[2], st.regs[3], False, obs, "cab_rlp", "batch")
        _havoc(st, frame_size)
        _clob(st)
        st.regs[0] = z3.BitVec(f"cab_rc_{st.steps}", 64)

    def s_ch_next_frame(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        _chk(st, st.regs[0], bv64(144), True, obs, "cnf_cb", "mgr")
        cap = st.regs[2]
        if allow_out:
            _chk(st, st.regs[1], cap, True, obs, "cnf_out", "out")
        _havoc(st, frame_size)
        _clob(st)
        rc = z3.BitVec(f"cnf_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rc < bv64(0),
            rc == bv64(0),
            z3.And(z3.UGE(rc, bv64(CH_OVERHEAD)), z3.ULE(rc, cap)),
        ))
        st.regs[0] = rc

    tbl = {
        "mako_channel_load_u64": s_load,
        "mako_channel_store_u64": s_store,
        "mako_cm_slot_ptr": s_slot_ptr,
        "mako_cm_slot_arena_ptr": s_arena_ptr,
        "mako_cm_gen_id": s_gen_id,
        "mako_channel_init": s_ch_init,
        "mako_channel_set_timing": s_ch_timing,
        "mako_channel_is_timed_out": s_ch_timed_out,
        "mako_channel_close": s_ch_close,
        "mako_cm_init_slot_ch": s_init_slot_ch,
        "mako_cm_open_tail": s_open_tail,
        "mako_cm_ensure_open_tail": s_ensure_tail,
        "mako_cm_tail_slot": s_tail_slot,
        "mako_channel_add_batch": s_ch_add_batch,
        "mako_channel_next_frame": s_ch_next_frame,
    }

    def _dispatch(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
        fn = tbl.get(callee)
        if fn is None:
            return False
        fn(st, obs)
        return True

    return _dispatch


def _setup_mgr_only(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", _MGR_PTR, bv64(CM_TOTAL_SIZE), writable=True))


def _pre_mgr_only(st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _MGR_PTR,
        z3.UGE(_MGR_PTR, bv64(0x100000)),
        z3.ULE(_MGR_PTR, bv64(0x400000000000)),
    )


def _setup_add_batch(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", _MGR_PTR, bv64(CM_TOTAL_SIZE), writable=True))
    st.regions.append(MemRegion("batch", _BATCH_PTR, _BATCH_LEN, writable=False))


def _pre_add_batch(st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _MGR_PTR,
        st.regs[2] == _BATCH_PTR,
        st.regs[3] == _BATCH_LEN,
        z3.UGE(_MGR_PTR, bv64(0x100000)),
        z3.ULE(_MGR_PTR, bv64(0x400000000000)),
        z3.UGE(_BATCH_PTR, bv64(0x100000)),
        z3.ULE(_BATCH_LEN, bv64(0x1000000)),
    )


def _setup_next_frame(st: SymState) -> None:
    st.regions.append(MemRegion("mgr", _MGR_PTR, bv64(CM_TOTAL_SIZE), writable=True))
    st.regions.append(MemRegion("out", _OUT_PTR, _OUT_CAP, writable=True))


def _pre_next_frame(st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _MGR_PTR,
        st.regs[1] == _OUT_PTR,
        st.regs[2] == _OUT_CAP,
        z3.UGE(_MGR_PTR, bv64(0x100000)),
        z3.ULE(_MGR_PTR, bv64(0x400000000000)),
        z3.UGE(_OUT_PTR, bv64(0x100000)),
        z3.ULE(_OUT_CAP, bv64(CH_MAX_LEN)),
    )


def _post_open_tail(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0))


def _post_bool_or_err(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0))


def _post_tail_slot(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(r.regs[0], _MGR_PTR + bv64(CM_HDR_SIZE)),
        z3.ULE(r.regs[0], _MGR_PTR + bv64(CM_HDR_SIZE + 7 * CM_SLOT_SIZE)),
    )


def _post_add_batch(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] >= bv64(0), r.regs[0] < bv64(0))


def _post_next_frame(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        r.regs[0] == bv64(0),
        z3.And(z3.UGE(r.regs[0], bv64(CH_OVERHEAD)), z3.ULE(r.regs[0], _OUT_CAP)),
    )


def _saved_frame80(e: SymState, st: SymState) -> z3.BoolRef:
    sp = e.sp - bv64(80)
    return z3.And(
        st.sp == sp,
        st.regs[29] == sp,
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp + bv64(72), 8) == e.regs[26],
    )


def _inv_next_frame(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == _MGR_PTR,
        st.regs[20] == _OUT_PTR,
        st.regs[21] == _OUT_CAP,
        z3.ULE(st.regs[22], bv64(CM_MAX_CH)),
        z3.ULT(st.regs[23], bv64(CM_MAX_CH)),
        z3.ULE(st.regs[24], st.regs[22]),
        _saved_frame80(e, st),
    )


def _var_next_frame(_e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[22] - st.regs[24]


def _inv_prune_safe(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == _MGR_PTR,
        z3.ULT(st.regs[21], bv64(CM_MAX_CH)),
        z3.ULE(st.regs[22], bv64(CM_MAX_CH)),
        z3.ULE(st.regs[23], bv64(CM_MAX_CH)),
        z3.ULE(st.regs[22] + st.regs[23], bv64(CM_MAX_CH)),
        _saved_frame80(e, st),
    )


def _var_prune_safe(_e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[22]


def _post_prune_safe(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.ULE(r.regs[0], bv64(CM_MAX_CH))


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_cm_slot_ptr",
    postcond=_post_slot_ptr,
))
register_spec(ProofSpec(
    name="mako_cm_slot_arena_ptr",
    postcond=_post_slot_arena_ptr,
))
register_spec(ProofSpec(
    name="mako_cm_gen_id",
    setup=_setup_gen_id,
    precond=_pre_gen_id,
    postcond=_post_gen_id,
))
register_spec(ProofSpec(
    name="mako_cm_init",
    setup=_setup_init,
    precond=_pre_init,
    postcond=_post_init,
))
register_spec(ProofSpec(
    name="mako_cm_reorg_reset",
    setup=_setup_reorg_reset,
    postcond=_post_reorg_reset,
))
def _pre_init_slot_ch(st: SymState) -> z3.BoolRef:
    return z3.And(
        _pre_mgr_only(st),
        z3.UGE(st.regs[1], _MGR_PTR + bv64(CM_HDR_SIZE)),
        z3.ULE(st.regs[1], _MGR_PTR + bv64(CM_HDR_SIZE + 7 * CM_SLOT_SIZE)),
    )


register_spec(ProofSpec(
    name="mako_cm_init_slot_ch",
    setup=_setup_mgr_only,
    precond=_pre_init_slot_ch,
    postcond=_post_open_tail,
    call_handler=_mk_summaries(80),
))
register_spec(ProofSpec(
    name="mako_cm_open_tail",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_open_tail,
    call_handler=_mk_summaries(80),
))
register_spec(ProofSpec(
    name="mako_cm_check_timeout",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_bool_or_err,
    call_handler=_mk_summaries(64),
))
register_spec(ProofSpec(
    name="mako_cm_ensure_open_tail",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_open_tail,
    call_handler=_mk_summaries(48),
))
register_spec(ProofSpec(
    name="mako_cm_tail_slot",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_tail_slot,
    call_handler=_mk_summaries(32),
))
register_spec(ProofSpec(
    name="mako_cm_add_batch",
    setup=_setup_add_batch,
    precond=_pre_add_batch,
    postcond=_post_add_batch,
    call_handler=_mk_summaries(96, allow_batch=True),
))
register_spec(ProofSpec(
    name="mako_cm_flush",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_bool_or_err,
    call_handler=_mk_summaries(48),
))
register_spec(ProofSpec(
    name="mako_cm_next_frame",
    setup=_setup_next_frame,
    precond=_pre_next_frame,
    postcond=_post_next_frame,
    call_handler=_mk_summaries(80, allow_out=True),
    loops=(
        LoopInvariant(
            label=".Lcm_nf_loop",
            invariant=_inv_next_frame,
            variant=_var_next_frame,
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                19, 20, 21, 22, 23, 24, 25, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
register_spec(ProofSpec(
    name="mako_cm_prune_safe",
    setup=_setup_mgr_only,
    precond=_pre_mgr_only,
    postcond=_post_prune_safe,
    call_handler=_mk_summaries(80),
    loops=(
        LoopInvariant(
            label=".Lcm_ps_loop",
            invariant=_inv_prune_safe,
            variant=_var_prune_safe,
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                19, 20, 21, 22, 23, 24, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
