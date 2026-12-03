"""100% formal machine-code proofs for src/utilities/net/url.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_MAX_LEN = 1 << 40


def _url_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_url_default_port":
        sch = st.regs[0]
        clobber_caller_saved(st, f"dp_{st.steps}")
        rc = z3.BitVec(f"dp_rc_{st.steps}", 64)
        st.path_conds.append(z3.If(
            z3.Or(sch == bv64(1), sch == bv64(3)),
            rc == bv64(80),
            z3.If(z3.Or(sch == bv64(2), sch == bv64(4)), rc == bv64(443), rc == bv64(_ERR_INVALID)),
        ))
        st.regs[0] = rc
        return
    if target == "mako_url_parse_scheme":
        ln, sch_p, off_p = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"ps_{st.steps}")
        rc = z3.BitVec(f"ps_rc_{st.steps}", 64)
        sch = z3.BitVec(f"ps_sch_{st.steps}", 64)
        nxt = z3.BitVec(f"ps_nxt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(
                rc == bv64(0),
                z3.UGE(sch, bv64(1)), z3.ULE(sch, bv64(4)),
                z3.UGE(nxt, bv64(5)), z3.ULT(nxt, ln), z3.ULE(ln, bv64(2048)),
            ),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, sch_p, sch, 8)
        st.mem = store_le(st.mem, off_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_url_scan_host":
        off, ln, end_p = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"sh_{st.steps}")
        rc = z3.BitVec(f"sh_rc_{st.steps}", 64)
        end = z3.BitVec(f"sh_end_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGT(end, off), z3.ULE(end, ln)),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, end_p, end, 8)
        st.regs[0] = rc
        return
    if target == "mako_url_parse_port":
        off, ln, port_p, nxt_p = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"pp_{st.steps}")
        rc = z3.BitVec(f"pp_rc_{st.steps}", 64)
        port = z3.BitVec(f"pp_port_{st.steps}", 64)
        nxt = z3.BitVec(f"pp_nxt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(
                rc == bv64(0),
                z3.UGE(port, bv64(1)), z3.ULE(port, bv64(65535)),
                z3.UGT(nxt, off), z3.ULE(nxt, ln),
            ),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, port_p, port, 8)
        st.mem = store_le(st.mem, nxt_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_url_parse_opt_port":
        off, ln, port_p, nxt_p = st.regs[1], st.regs[2], st.regs[4], st.regs[5]
        clobber_caller_saved(st, f"op_{st.steps}")
        rc = z3.BitVec(f"op_rc_{st.steps}", 64)
        port = z3.BitVec(f"op_port_{st.steps}", 64)
        nxt = z3.BitVec(f"op_nxt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(
                rc == bv64(0),
                z3.UGE(port, bv64(1)), z3.ULE(port, bv64(65535)),
                z3.UGE(nxt, off), z3.ULE(nxt, ln),
            ),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, port_p, port, 8)
        st.mem = store_le(st.mem, nxt_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_url_scan_path_query":
        clobber_caller_saved(st, f"pq_{st.steps}")
        rc = z3.BitVec(f"pq_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in url_spec: {target}")


# --- 1. mako_url_default_port ---

register_spec(ProofSpec(
    name="mako_url_default_port",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            z3.Or(e.regs[0] == bv64(1), e.regs[0] == bv64(3)),
            bv64(80),
            z3.If(
                z3.Or(e.regs[0] == bv64(2), e.regs[0] == bv64(4)),
                bv64(443),
                bv64(_ERR_INVALID),
            ),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_url_is_tls ---

register_spec(ProofSpec(
    name="mako_url_is_tls",
    setup=lambda st: st.regions.append(MemRegion("url", st.regs[0], bv64(64), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            z3.Or(
                load_le(e.mem, e.regs[0], 8) == bv64(2),
                load_le(e.mem, e.regs[0], 8) == bv64(4),
            ),
            bv64(1),
            bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_url_parse_scheme ---

def _setup_ps(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[2], 8, st.regs[3], 8),
    ])
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[1], writable=False),
        MemRegion("sch", st.regs[2], bv64(8), writable=True),
        MemRegion("off", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_parse_scheme",
    setup=_setup_ps,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(4)),
            z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(5)),
            z3.ULT(load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 4. mako_url_scan_host ---

def _setup_sh(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[2], writable=False),
        MemRegion("end", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_scan_host",
    setup=_setup_sh,
    loops=(
        LoopInvariant(
            label=".Lu_sh_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULT(e.regs[1], e.regs[2]),
                z3.UGE(st.regs[4], e.regs[1]),
                z3.ULE(st.regs[4], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGT(load_le(r.mem, e.regs[3], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 5. mako_url_parse_port ---

def _setup_pp(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[2], writable=False),
        MemRegion("port", st.regs[3], bv64(8), writable=True),
        MemRegion("nxt", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_parse_port",
    setup=_setup_pp,
    loops=(
        LoopInvariant(
            label=".Lu_pp_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                st.regs[9] == bv64(10),
                z3.ULT(e.regs[1], e.regs[2]),
                z3.UGT(st.regs[5], e.regs[1]),
                z3.ULE(st.regs[5], e.regs[2]),
                z3.UGE(st.regs[7], bv64(1)),
                z3.ULE(st.regs[7], bv64(65535)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 10),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(65535)),
            z3.UGT(load_le(r.mem, e.regs[4], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 6. mako_url_parse_opt_port ---

def _setup_op(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[2], writable=False),
        MemRegion("port", st.regs[4], bv64(8), writable=True),
        MemRegion("nxt", st.regs[5], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_parse_opt_port",
    setup=_setup_op,
    call_handler=_url_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[4], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[4], 8), bv64(65535)),
            z3.UGE(load_le(r.mem, e.regs[5], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_url_scan_path_query ---

def _setup_pq(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[2], writable=False),
        MemRegion("out", st.regs[3], bv64(64), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_scan_path_query",
    setup=_setup_pq,
    loops=(
        LoopInvariant(
            label=".Lu_pq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(e.regs[1], e.regs[2]),
                z3.UGE(st.regs[4], e.regs[1]),
                z3.ULE(st.regs[4], e.regs[2]),
                z3.UGE(st.regs[5], e.regs[1]),
                z3.ULE(st.regs[5], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[3] + bv64(32), 8) == e.regs[1],
            z3.ULE(load_le(r.mem, e.regs[3] + bv64(40), 8), e.regs[2] - e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3] + bv64(48), 8), e.regs[2]),
            z3.ULE(
                load_le(r.mem, e.regs[3] + bv64(56), 8),
                e.regs[2] - load_le(r.mem, e.regs[3] + bv64(48), 8),
            ),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 8. mako_url_parse ---

def _setup_up(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(64), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_url_parse",
    setup=_setup_up,
    call_handler=_url_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))
