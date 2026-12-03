"""100% formal machine-code proofs for src/utilities/io/event_loop.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_IO = (1 << 64) - 12
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14
_MAX_T = 32
_MAX_F = 32
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_evl_ns_to_ms ---

register_spec(ProofSpec(
    name="mako_evl_ns_to_ms",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(1_000_000)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_evl_clear_tables ---

def _setup_ct(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], _MAX_T * 32, st.regs[2], _MAX_F * 24))
    st.regions.extend([
        MemRegion("timers", st.regs[0], bv64(_MAX_T * 32), writable=True),
        MemRegion("fds", st.regs[2], bv64(_MAX_F * 24), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_clear_tables",
    setup=_setup_ct,
    precond=lambda e: z3.And(z3.ULE(e.regs[1], bv64(_MAX_T)), z3.ULE(e.regs[3], bv64(_MAX_F))),
    loops=(
        LoopInvariant(
            label=".Levl_ct_tl",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(e.regs[1], bv64(_MAX_T)),
                z3.ULE(e.regs[3], bv64(_MAX_F)),
                z3.ULE(st.regs[4], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 5),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Levl_ct_fl",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(e.regs[3], bv64(_MAX_F)),
                z3.ULE(st.regs[4], e.regs[3]),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 3. mako_evl_init ---

def _setup_init(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], 64, st.regs[3], _MAX_T * 32),
        regions_disjoint(st.regs[0], 64, st.regs[5], _MAX_F * 24),
        regions_disjoint(st.regs[3], _MAX_T * 32, st.regs[5], _MAX_F * 24),
    ])
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=True),
        MemRegion("timers", st.regs[3], bv64(_MAX_T * 32), writable=True),
        MemRegion("fds", st.regs[5], bv64(_MAX_F * 24), writable=True),
    ])


def _call_clear(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_evl_clear_tables":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_evl_init",
    setup=_setup_init,
    call_handler=_call_clear,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(e.regs[4], bv64(1)), z3.ULE(e.regs[4], bv64(_MAX_T)),
            z3.UGE(e.regs[6], bv64(1)), z3.ULE(e.regs[6], bv64(_MAX_F)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4. mako_evl_timer_arm ---

def _setup_el_timers(st: SymState) -> None:
    tptr = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.path_conds.append(regions_disjoint(st.regs[0], 64, tptr, _MAX_T * 32))
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=True),
        MemRegion("timers", tptr, bv64(_MAX_T * 32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_timer_arm",
    setup=_setup_el_timers,
    loops=(
        LoopInvariant(
            label=".Levl_ta_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == load_le(e.mem, e.regs[0] + bv64(16), 8),
                st.regs[5] == load_le(e.mem, e.regs[0] + bv64(24), 8),
                z3.UGE(st.regs[5], bv64(1)),
                z3.ULE(st.regs[5], bv64(_MAX_T)),
                z3.ULE(st.regs[6], st.regs[5]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[5] - st.regs[6],
            havoc_regs=(6, 7, 8),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULT(r.regs[0], bv64(_MAX_T)),
        r.regs[0] == bv64(_ERR_FULL),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 5. mako_evl_timer_cancel ---

register_spec(ProofSpec(
    name="mako_evl_timer_cancel",
    setup=_setup_el_timers,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 6a. mako_evl_min_delta_ns ---

def _setup_md(st: SymState) -> None:
    tptr = load_le(st.mem, st.regs[0] + bv64(16), 8)
    st.path_conds.extend([
        regions_disjoint(st.regs[0], 64, tptr, _MAX_T * 32),
        regions_disjoint(st.regs[0], 64, st.regs[2], 8),
        regions_disjoint(tptr, _MAX_T * 32, st.regs[2], 8),
    ])
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=False),
        MemRegion("timers", tptr, bv64(_MAX_T * 32), writable=False),
        MemRegion("has_active", st.regs[2], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_min_delta_ns",
    setup=_setup_md,
    loops=(
        LoopInvariant(
            label=".Levl_md_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == load_le(e.mem, e.regs[0] + bv64(16), 8),
                st.regs[4] == load_le(e.mem, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[4], bv64(_MAX_T)),
                z3.ULE(st.regs[7], st.regs[4]),
                z3.Or(st.regs[5] == bv64(0), st.regs[5] == bv64(1)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[7],
            havoc_regs=(5, 6, 7, 8, 9, 10, 11),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        load_le(r.mem, e.regs[2], 8) == bv64(0),
        load_le(r.mem, e.regs[2], 8) == bv64(1),
    ),
))


# --- 6b. mako_evl_next_timeout_ms ---

def _call_nt(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_evl_min_delta_ns":
        ha = _fresh("ha")
        d = _fresh("delta")
        st.path_conds.append(z3.Or(ha == bv64(0), ha == bv64(1)))
        st.mem = store_le(st.mem, st.regs[2], ha, 8)
        st.regs[0] = d
        return
    if target == "mako_evl_ns_to_ms":
        st.regs[0] = _fresh("ms")
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_evl_next_timeout_ms",
    call_handler=_call_nt,
    postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[2]),
))


# --- 7. mako_evl_fire_timers ---

def _setup_ft(st: SymState) -> None:
    tptr = load_le(st.mem, st.regs[0] + bv64(16), 8)
    cap_clamped = z3.If(z3.ULE(st.regs[3], bv64(_MAX_T)), st.regs[3], bv64(_MAX_T))
    out_bytes = cap_clamped * bv64(24)
    st.path_conds.extend([
        regions_disjoint(st.regs[0], 64, tptr, _MAX_T * 32),
        regions_disjoint(st.regs[0], 64, st.regs[2], out_bytes),
        regions_disjoint(tptr, _MAX_T * 32, st.regs[2], out_bytes),
    ])
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=True),
        MemRegion("timers", tptr, bv64(_MAX_T * 32), writable=True),
        MemRegion("out", st.regs[2], out_bytes, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_fire_timers",
    setup=_setup_ft,
    loops=(
        LoopInvariant(
            label=".Levl_ft_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == load_le(e.mem, e.regs[0] + bv64(16), 8),
                st.regs[5] == load_le(e.mem, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[5], bv64(_MAX_T)),
                z3.ULE(st.regs[7], st.regs[5]),
                z3.ULE(st.regs[6], st.regs[7]),
                z3.ULE(st.regs[6], e.regs[3]),
            ),
            variant=lambda e, st: st.regs[5] - st.regs[7],
            havoc_regs=(6, 7, 8, 9, 10, 11, 12, 13, 14),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULE(r.regs[0], e.regs[3]), z3.ULE(r.regs[0], bv64(_MAX_T))),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8 & 9. mako_evl_fd_register & mako_evl_fd_unregister ---

def _setup_el_fds(st: SymState) -> None:
    fptr = load_le(st.mem, st.regs[0] + bv64(32), 8)
    st.path_conds.append(regions_disjoint(st.regs[0], 64, fptr, _MAX_F * 24))
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=False),
        MemRegion("fds", fptr, bv64(_MAX_F * 24), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_fd_register",
    setup=_setup_el_fds,
    loops=(
        LoopInvariant(
            label=".Levl_fr_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == load_le(e.mem, e.regs[0] + bv64(32), 8),
                st.regs[4] == load_le(e.mem, e.regs[0] + bv64(40), 8),
                z3.UGE(st.regs[4], bv64(1)),
                z3.ULE(st.regs[4], bv64(_MAX_F)),
                z3.ULE(st.regs[5], st.regs[4]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[5],
            havoc_regs=(5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULT(r.regs[0], bv64(_MAX_F)),
        r.regs[0] == bv64(_ERR_FULL),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))

register_spec(ProofSpec(
    name="mako_evl_fd_unregister",
    setup=_setup_el_fds,
    loops=(
        LoopInvariant(
            label=".Levl_fu_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == load_le(e.mem, e.regs[0] + bv64(32), 8),
                st.regs[3] == load_le(e.mem, e.regs[0] + bv64(40), 8),
                z3.ULE(st.regs[3], bv64(_MAX_F)),
                z3.ULE(st.regs[4], st.regs[3]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 10a. mako_evl_pack_fd_events ---

def _setup_pk(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16 * 24, st.regs[2], 16 * 24))
    st.regions.extend([
        MemRegion("revs", st.regs[0], bv64(16 * 24), writable=False),
        MemRegion("dst", st.regs[2], bv64(16 * 24), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evl_pack_fd_events",
    setup=_setup_pk,
    precond=lambda e: z3.ULE(e.regs[1], bv64(16)),
    loops=(
        LoopInvariant(
            label=".Levl_pk_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[4] == bv64(2),
                z3.ULE(e.regs[1], bv64(16)),
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 10b. mako_evl_poll_once ---

def _setup_po(st: SymState) -> None:
    cap_c = z3.If(z3.ULE(st.regs[3], bv64(64)), st.regs[3], bv64(64))
    st.path_conds.append(regions_disjoint(st.regs[0], 64, st.regs[2], cap_c * bv64(24)))
    st.regions.extend([
        MemRegion("el", st.regs[0], bv64(64), writable=True),
        MemRegion("out", st.regs[2], cap_c * bv64(24), writable=True),
    ])


def _call_po(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_io_clock_ns":
        st.regs[0] = _fresh("now")
        return
    if target == "mako_evl_fire_timers":
        n = _fresh("ft_n")
        st.path_conds.append(z3.Or(
            z3.And(z3.ULE(n, st.regs[3]), z3.ULE(n, bv64(_MAX_T))),
            n == bv64(_ERR_INVALID),
        ))
        st.regs[0] = n
        return
    if target == "mako_evl_next_timeout_ms":
        w = _fresh("w_ms")
        st.path_conds.append(z3.ULE(w, st.regs[2]))
        st.regs[0] = w
        return
    if target == "mako_kqueue_poll":
        n = _fresh("kq_n")
        st.path_conds.append(z3.Or(
            z3.And(z3.ULE(n, st.regs[2]), z3.ULE(n, bv64(16))),
            n == bv64(_ERR_INVALID),
            n == bv64(_ERR_IO),
        ))
        st.regs[0] = n
        return
    if target == "mako_evl_pack_fd_events":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_evl_poll_once",
    setup=_setup_po,
    call_handler=_call_po,
    stack_limit=640,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[3]),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))
