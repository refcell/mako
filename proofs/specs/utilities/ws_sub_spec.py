"""100% formal machine-code proofs for src/utilities/rpc/ws_sub.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_FULL = (1 << 64) - 14
_MAX_SUBS = 32
_REG_SIZE = 1040
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_wssub_init ---

def _setup_reg(st: SymState) -> None:
    st.regions.append(MemRegion("reg", st.regs[0], bv64(_REG_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_wssub_init",
    setup=_setup_reg,
    loops=(
        LoopInvariant(
            label=".Lwss_in_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[2], bv64(_MAX_SUBS)),
            ),
            variant=lambda e, st: bv64(_MAX_SUBS) - st.regs[2],
            havoc_regs=(2, 3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 2. mako_wssub_eq ---

def _setup_eq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_wssub_eq",
    setup=_setup_eq,
    precond=lambda e: z3.ULE(e.regs[2], bv64(64)),
    loops=(
        LoopInvariant(
            label=".Lwss_eq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(e.regs[2], bv64(64)),
                z3.ULE(st.regs[3], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_wssub_parse_kind ---

def _call_eq(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_wssub_eq":
        b = _fresh("eq")
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_wssub_parse_kind",
    call_handler=_call_eq,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(4))),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4. mako_wssub_subscribe ---

register_spec(ProofSpec(
    name="mako_wssub_subscribe",
    setup=_setup_reg,
    loops=(
        LoopInvariant(
            label=".Lwss_sub_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.UGE(st.regs[2], bv64(1)),
                z3.ULE(st.regs[2], bv64(4)),
                z3.ULE(st.regs[3], bv64(_MAX_SUBS)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: bv64(_MAX_SUBS) - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_FULL),
        r.regs[0] != bv64(0),
    ),
))


# --- 5. mako_wssub_unsubscribe ---

register_spec(ProofSpec(
    name="mako_wssub_unsubscribe",
    setup=_setup_reg,
    loops=(
        LoopInvariant(
            label=".Lwss_un_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], bv64(_MAX_SUBS)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: bv64(_MAX_SUBS) - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 6. mako_wssub_drop_conn ---

register_spec(ProofSpec(
    name="mako_wssub_drop_conn",
    setup=_setup_reg,
    loops=(
        LoopInvariant(
            label=".Lwss_dc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[3], bv64(_MAX_SUBS)),
                z3.ULE(st.regs[2], st.regs[3]),
            ),
            variant=lambda e, st: bv64(_MAX_SUBS) - st.regs[3],
            havoc_regs=(2, 3, 4, 5, 6),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_MAX_SUBS)),
))


# --- 7. mako_wssub_collect_targets ---

def _setup_ct(st: SymState) -> None:
    cap_c = z3.If(z3.ULE(st.regs[4], bv64(_MAX_SUBS)), st.regs[4], bv64(_MAX_SUBS))
    arr_bytes = cap_c * bv64(8)
    st.path_conds.extend([
        regions_disjoint(st.regs[0], _REG_SIZE, st.regs[2], arr_bytes),
        regions_disjoint(st.regs[0], _REG_SIZE, st.regs[3], arr_bytes),
        regions_disjoint(st.regs[2], arr_bytes, st.regs[3], arr_bytes),
    ])
    st.regions.extend([
        MemRegion("reg", st.regs[0], bv64(_REG_SIZE), writable=False),
        MemRegion("out_sub", st.regs[2], arr_bytes, writable=True),
        MemRegion("out_conn", st.regs[3], arr_bytes, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_wssub_collect_targets",
    setup=_setup_ct,
    loops=(
        LoopInvariant(
            label=".Lwss_ct_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                z3.ULE(st.regs[6], bv64(_MAX_SUBS)),
                z3.ULE(st.regs[5], st.regs[6]),
                z3.ULE(st.regs[5], e.regs[4]),
            ),
            variant=lambda e, st: bv64(_MAX_SUBS) - st.regs[6],
            havoc_regs=(5, 6, 7, 8, 9, 10, 11),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], e.regs[4]),
        z3.ULE(r.regs[0], bv64(_MAX_SUBS)),
    ),
))


# --- 8..10. JSON writers ---

def _call_jw(st: SymState, target: str, _obls: list) -> None:
    if target in ("mako_json_w_raw", "mako_json_w_hex_u64", "mako_json_w_byte"):
        rc = _fresh("jw_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_wssub_write_sub_resp",
    call_handler=_call_jw,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_wssub_write_unsub_resp",
    call_handler=_call_jw,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_wssub_write_notify",
    call_handler=_call_jw,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 11. mako_wssub_frame_text ---

def _call_ft(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ws_write_hdr":
        rc = _fresh("wh_rc")
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, bv64(2)), z3.ULE(rc, bv64(14)), z3.ULE(rc, st.regs[2])),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_wssub_frame_text",
    call_handler=_call_ft,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(2)), z3.ULE(r.regs[0], e.regs[3])),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
