"""100% formal machine-code proofs for src/consensus/derive/channel_bank.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_CH_MAX_FRAMES = 64
_CB_CAP = 16
_CH_SIZE = 1088
_CB_SIZE = 17568
_FRAME_SIZE = 40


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


def _setup_ch_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ch", st.regs[0], bv64(_CH_SIZE), writable=True),
        MemRegion("id", st.regs[1], bv64(16), writable=False),
    ])


def _post_ch_init(e: SymState, r: SymState) -> z3.BoolRef:
    ch, cid, blk = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, ch + bv64(0), 8) == load_le(e.mem, cid + bv64(0), 8),
        load_le(r.mem, ch + bv64(8), 8) == load_le(e.mem, cid + bv64(8), 8),
        load_le(r.mem, ch + bv64(16), 8) == blk,
        load_le(r.mem, ch + bv64(24), 8) == bv64(0),
        load_le(r.mem, ch + bv64(40), 8) == bv64(0),
        load_le(r.mem, ch + bv64(48), 1) == z3.BitVecVal(0, 8),
        load_le(r.mem, ch + bv64(49), 1) == z3.BitVecVal(1, 8),
    )


def _post_ch_is_ready(e: SymState, r: SymState) -> z3.BoolRef:
    ch = e.regs[0]
    act = load_le(e.mem, ch + bv64(49), 1)
    cls = load_le(e.mem, ch + bv64(48), 1)
    last = z3.ZeroExt(48, load_le(e.mem, ch + bv64(50), 2))
    mask = load_le(e.mem, ch + bv64(40), 8)
    full = z3.LShR(bv64(-1), bv64(63) - last)
    ready = z3.And(
        act != z3.BitVecVal(0, 8),
        cls != z3.BitVecVal(0, 8),
        z3.ULT(last, bv64(64)),
        mask == full,
    )
    return z3.And(r.regs[0] == z3.If(ready, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _post_ch_timed_out(e: SymState, r: SymState) -> z3.BoolRef:
    open_n = load_le(e.mem, e.regs[0] + bv64(16), 8)
    l1_n, tout = e.regs[1], e.regs[2]
    to = z3.And(z3.UGT(l1_n, open_n), z3.UGT(l1_n - open_n, tout))
    return z3.And(r.regs[0] == z3.If(to, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _chpa_inv(e: SymState, st: SymState) -> z3.BoolRef:
    est0 = load_le(e.mem, e.regs[0] + bv64(24), 8)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[7] == e.regs[0] + bv64(56),
        z3.ULE(st.regs[2], bv64(_CH_MAX_FRAMES)),
        z3.ULE(st.regs[3], est0),
        st.regs[3] + st.regs[6] == est0,
        st.mem.eq_mem(e.mem),
    )


def _cb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ch_prune_after":
        check_mem_access(st, st.regs[0], _CH_SIZE, True, obligations, f"chpa_0x{st.pc:x}")
        tag = f"chpa_{st.steps}"
        freed = z3.BitVec(f"{tag}_freed", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = freed
        return
    if target == "mako_ch_init":
        check_mem_access(st, st.regs[0], _CH_SIZE, True, obligations, f"chi_ch_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"chi_id_0x{st.pc:x}")
        clobber_caller_saved(st, f"chi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_ch_is_timed_out":
        check_mem_access(st, st.regs[0], _CH_SIZE, False, obligations, f"chto_0x{st.pc:x}")
        tag = f"chto_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_ch_is_ready":
        check_mem_access(st, st.regs[0], _CH_SIZE, False, obligations, f"chr_0x{st.pc:x}")
        tag = f"chr_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_ch_add_frame":
        check_mem_access(st, st.regs[0], _CH_SIZE, True, obligations, f"chaf_ch_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FRAME_SIZE, False, obligations, f"chaf_f_0x{st.pc:x}")
        tag = f"chaf_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        ok = z3.ULE(res, bv64(1 << 40))
        err = z3.Or(res == bv64(-1), res == bv64(-14))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_cb_evict_at":
        cb_p = st.regs[0]
        cb0 = st.regions[0].base
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"cbe_base_0x{st.pc:x}", z3.Implies(pcond, cb_p == cb0)))
        old_cnt = load_le(st.mem, cb0 + bv64(0), 8)
        old_tot = load_le(st.mem, cb0 + bv64(8), 8)
        tag = f"cbe_{st.steps}"
        freed = z3.BitVec(f"{tag}_freed", 64)
        new_tot = z3.BitVec(f"{tag}_tot", 64)
        new_cnt = z3.If(
            z3.And(z3.UGT(old_cnt, bv64(0)), z3.ULE(old_cnt, bv64(_CB_CAP))),
            old_cnt - bv64(1),
            old_cnt,
        )
        st.path_conds.append(z3.ULE(new_tot, old_tot))
        st.mem = store_le(st.mem, cb0 + bv64(0), new_cnt, 8).store(cb0 + bv64(8), new_tot, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = freed
        return
    if target == "mako_cb_prune_size":
        cb_p = st.regs[0]
        cb0 = st.regions[0].base
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"cbps_base_0x{st.pc:x}", z3.Implies(pcond, cb_p == cb0)))
        max_sz = load_le(st.mem, cb0 + bv64(16), 8)
        tag = f"cbps_{st.steps}"
        ev = z3.BitVec(f"{tag}_ev", 64)
        ncnt = z3.BitVec(f"{tag}_cnt", 64)
        ntot = z3.BitVec(f"{tag}_tot", 64)
        st.path_conds.append(z3.And(
            z3.ULE(ncnt, bv64(_CB_CAP)),
            z3.Or(z3.ULE(ntot, max_sz), ncnt == bv64(0)),
        ))
        st.mem = store_le(st.mem, cb0 + bv64(0), ncnt, 8).store(cb0 + bv64(8), ntot, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ev
        return
    if target == "mako_cb_open_channel":
        cb_p = st.regs[0]
        check_mem_access(st, cb_p, _CB_SIZE, True, obligations, f"cboc_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FRAME_SIZE, False, obligations, f"cboc_f_0x{st.pc:x}")
        tag = f"cboc_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, bv64(_CB_CAP)), res == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_cb_find_slot":
        check_mem_access(st, st.regs[0], _CB_SIZE, False, obligations, f"cbf_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"cbf_id_0x{st.pc:x}")
        cnt = load_le(st.mem, st.regs[0] + bv64(0), 8)
        tag = f"cbf_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, cnt), res == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_cb_alloc_slot":
        check_mem_access(st, st.regs[0], _CB_SIZE, False, obligations, f"cba_cb_0x{st.pc:x}")
        tag = f"cba_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, bv64(_CB_CAP)), res == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_cb_ingest_holocene":
        check_mem_access(st, st.regs[0], _CB_SIZE, True, obligations, f"cbh_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FRAME_SIZE, False, obligations, f"cbh_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"cbh_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_cb_holocene_prepare":
        cb_p = st.regs[0]
        cb0 = st.regions[0].base
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"cbhp_base_0x{st.pc:x}", z3.Implies(pcond, cb_p == cb0)))
        check_mem_access(st, st.regs[1], _FRAME_SIZE, False, obligations, f"cbhp_f_0x{st.pc:x}")
        tag = f"cbhp_{st.steps}"
        ncnt = z3.BitVec(f"{tag}_cnt", 64)
        st.path_conds.append(z3.ULE(ncnt, bv64(1)))
        st.mem = store_le(st.mem, cb0 + bv64(0), ncnt, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(0)
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_ch_add(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ch", st.regs[0], bv64(_CH_SIZE), writable=True),
        MemRegion("frame", st.regs[1], bv64(_FRAME_SIZE), writable=False),
    ])


def _pre_ch_add(st: SymState) -> z3.BoolRef:
    est = load_le(st.mem, st.regs[0] + bv64(24), 8)
    return z3.And(
        z3.ULE(est, bv64(1 << 40)),
        _disjoint_dyn(st.regs[0], bv64(_CH_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    )


def _post_ch_add(e: SymState, r: SymState) -> z3.BoolRef:
    ret = r.regs[0]
    return z3.Or(z3.ULE(ret, bv64(1 << 41)), ret == bv64(-1), ret == bv64(-14))


def _cbi_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[4] == bv64(_CH_SIZE),
        st.regs[5] == e.regs[0] + bv64(160),
        z3.ULE(st.regs[3], bv64(_CB_CAP)),
        load_le(st.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(16), 8) == e.regs[1],
        load_le(st.mem, e.regs[0] + bv64(24), 8) == e.regs[2],
    )


def _cbf_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(e.mem, e.regs[0] + bv64(0), 8)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[2] == cnt,
        st.regs[6] == e.regs[0] + bv64(32),
        st.regs[7] == e.regs[0] + bv64(160),
        st.regs[8] == bv64(_CH_SIZE),
        z3.ULE(cnt, bv64(_CB_CAP)),
        z3.ULE(st.regs[5], cnt),
        st.mem.eq_mem(e.mem),
    )


def _cba_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[2] == e.regs[0] + bv64(160),
        st.regs[3] == bv64(_CH_SIZE),
        z3.ULE(st.regs[1], bv64(_CB_CAP)),
        st.mem.eq_mem(e.mem),
    )


def _cbe_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cnt0 = load_le(e.mem, e.regs[0] + bv64(0), 8)
    tot0 = load_le(e.mem, e.regs[0] + bv64(8), 8)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[3] == e.regs[0] + bv64(32),
        z3.UGT(cnt0, bv64(0)),
        z3.ULE(cnt0, bv64(_CB_CAP)),
        st.regs[2] == cnt0 - bv64(1),
        z3.ULE(st.regs[10], st.regs[2]),
        load_le(st.mem, e.regs[0] + bv64(0), 8) == cnt0 - bv64(1),
        z3.ULE(load_le(st.mem, e.regs[0] + bv64(8), 8), tot0),
    )


def _cbps_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cb = e.regs[0]
    cnt = load_le(st.mem, cb + bv64(0), 8)
    max_sz = load_le(e.mem, cb + bv64(16), 8)
    return z3.And(
        _saved(e, st, 48, (19, 20, 21)),
        st.regs[19] == cb,
        st.regs[21] == max_sz,
        load_le(st.mem, cb + bv64(16), 8) == max_sz,
        z3.ULE(cnt, bv64(_CB_CAP)),
    )


def _post_cb_prune(e: SymState, r: SymState) -> z3.BoolRef:
    cb = e.regs[0]
    cnt = load_le(r.mem, cb + bv64(0), 8)
    tot = load_le(r.mem, cb + bv64(8), 8)
    max_sz = load_le(e.mem, cb + bv64(16), 8)
    return z3.And(
        z3.ULE(cnt, bv64(_CB_CAP)),
        z3.Or(z3.ULE(tot, max_sz), cnt == bv64(0)),
    )


def _setup_cb_ingest(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=True),
        MemRegion("frame", st.regs[1], bv64(_FRAME_SIZE), writable=False),
    ])


def _pre_cb_ingest(st: SymState) -> z3.BoolRef:
    cb = st.regs[0]
    cnt = load_le(st.mem, cb + bv64(0), 8)
    return z3.And(
        z3.ULE(cnt, bv64(_CB_CAP)),
        _disjoint_dyn(cb, bv64(_CB_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    )


def _cbfr_prune_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cb = e.regs[0]
    cnt = load_le(st.mem, cb + bv64(0), 8)
    return z3.And(
        _saved(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == cb,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(cnt, bv64(_CB_CAP)),
    )


def _cbfr_scan_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cb = e.regs[0]
    return z3.And(
        _saved(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == cb,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[24], bv64(_CB_CAP)),
        z3.ULE(st.regs[23], st.regs[24]),
    )


register_spec(ProofSpec(
    name="mako_ch_init",
    setup=_setup_ch_init,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_CH_SIZE), st.regs[1], bv64(16)),
    postcond=_post_ch_init,
))
register_spec(ProofSpec(
    name="mako_ch_is_ready",
    setup=lambda st: st.regions.append(MemRegion("ch", st.regs[0], bv64(_CH_SIZE), writable=False)),
    postcond=_post_ch_is_ready,
))
register_spec(ProofSpec(
    name="mako_ch_is_timed_out",
    setup=lambda st: st.regions.append(MemRegion("ch", st.regs[0], bv64(_CH_SIZE), writable=False)),
    postcond=_post_ch_timed_out,
))
register_spec(ProofSpec(
    name="mako_ch_prune_after",
    setup=lambda st: st.regions.append(MemRegion("ch", st.regs[0], bv64(_CH_SIZE), writable=True)),
    precond=lambda st: z3.ULT(st.regs[1], bv64(_CH_MAX_FRAMES)),
    loops=(
        LoopInvariant(
            label=".Lchpa_loop",
            invariant=_chpa_inv,
            variant=lambda e, st: bv64(_CH_MAX_FRAMES) - st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6, 8, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], load_le(e.mem, e.regs[0] + bv64(24), 8)),
))
register_spec(ProofSpec(
    name="mako_ch_add_frame",
    setup=_setup_ch_add,
    precond=_pre_ch_add,
    call_handler=_cb_call_handler,
    postcond=_post_ch_add,
))
register_spec(ProofSpec(
    name="mako_cb_init",
    setup=lambda st: st.regions.append(MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=True)),
    loops=(
        LoopInvariant(
            label=".Lcbi_loop",
            invariant=_cbi_inv,
            variant=lambda e, st: bv64(_CB_CAP) - st.regs[3],
            havoc_regs=(3, 6),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
    ),
))
register_spec(ProofSpec(
    name="mako_cb_find_slot",
    setup=lambda st: st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=False),
        MemRegion("id", st.regs[1], bv64(16), writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Lcbf_loop",
            invariant=_cbf_inv,
            variant=lambda e, st: st.regs[2] - st.regs[5],
            havoc_regs=(5, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(z3.ULT(r.regs[0], load_le(e.mem, e.regs[0] + bv64(0), 8)), r.regs[0] == bv64(-13)),
        r.mem.eq_mem(e.mem),
    ),
))
register_spec(ProofSpec(
    name="mako_cb_alloc_slot",
    setup=lambda st: st.regions.append(MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=False)),
    loops=(
        LoopInvariant(
            label=".Lcba_loop",
            invariant=_cba_inv,
            variant=lambda e, st: bv64(_CB_CAP) - st.regs[1],
            havoc_regs=(1, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(z3.ULT(r.regs[0], bv64(_CB_CAP)), r.regs[0] == bv64(-14)),
        r.mem.eq_mem(e.mem),
    ),
))
register_spec(ProofSpec(
    name="mako_cb_evict_at",
    setup=lambda st: st.regions.append(MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=True)),
    loops=(
        LoopInvariant(
            label=".Lcbe_shift",
            invariant=_cbe_inv,
            variant=lambda e, st: st.regs[2] - st.regs[10],
            havoc_regs=(10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(
        load_le(r.mem, e.regs[0] + bv64(8), 8), load_le(e.mem, e.regs[0] + bv64(8), 8)
    ),
))
register_spec(ProofSpec(
    name="mako_cb_prune_size",
    setup=lambda st: st.regions.append(MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=True)),
    precond=lambda st: z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(_CB_CAP)),
    call_handler=_cb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcbps_loop",
            invariant=_cbps_inv,
            variant=lambda e, st: load_le(st.mem, e.regs[0] + bv64(0), 8),
            havoc_regs=(0, 1, 2, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_cb_prune,
))
register_spec(ProofSpec(
    name="mako_cb_holocene_prepare",
    setup=_setup_cb_ingest,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(1)),
        _disjoint_dyn(st.regs[0], bv64(_CB_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    ),
    call_handler=_cb_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

register_spec(ProofSpec(
    name="mako_cb_ingest_holocene",
    setup=_setup_cb_ingest,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(1)),
        _disjoint_dyn(st.regs[0], bv64(_CB_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    ),
    call_handler=_cb_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_cb_open_channel",
    setup=_setup_cb_ingest,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(_CB_CAP)),
        _disjoint_dyn(st.regs[0], bv64(_CB_SIZE), st.regs[1], bv64(_FRAME_SIZE)),
    ),
    call_handler=_cb_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULT(r.regs[0], bv64(_CB_CAP)), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_cb_ingest_frame",
    setup=_setup_cb_ingest,
    precond=_pre_cb_ingest,
    call_handler=_cb_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_cb_find_ready",
    setup=lambda st: st.regions.append(MemRegion("cb", st.regs[0], bv64(_CB_SIZE), writable=True)),
    precond=lambda st: z3.ULE(load_le(st.mem, st.regs[0] + bv64(0), 8), bv64(_CB_CAP)),
    call_handler=_cb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcbfr_prune",
            invariant=_cbfr_prune_inv,
            variant=lambda e, st: load_le(st.mem, e.regs[0] + bv64(0), 8),
            havoc_regs=(0, 1, 2, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lcbfr_scan",
            invariant=_cbfr_scan_inv,
            variant=lambda e, st: st.regs[24] - st.regs[23],
            havoc_regs=(0, 1, 2, 4, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(z3.ULT(r.regs[0], bv64(_CB_CAP)), r.regs[0] == bv64(-13)),
))
