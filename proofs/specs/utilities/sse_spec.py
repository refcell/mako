"""100% formal machine-code proofs for src/utilities/http/sse.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LINE = 4096
_HDR_LEN = 101
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_sse_no_ctl ---

def _setup_buf(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))


register_spec(ProofSpec(
    name="mako_sse_no_ctl",
    setup=_setup_buf,
    precond=lambda e: z3.ULE(e.regs[1], bv64(_MAX_LINE)),
    loops=(
        LoopInvariant(
            label=".Lsse_nc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(e.regs[1], bv64(_MAX_LINE)),
                z3.ULE(st.regs[2], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_sse_write_resp_hdr ---

def _call_copy(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_sse_write_resp_hdr",
    call_handler=_call_copy,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(_HDR_LEN), z3.UGE(e.regs[1], bv64(_HDR_LEN))),
        z3.And(r.regs[0] == bv64(_ERR_BOUNDS), z3.ULT(e.regs[1], bv64(_HDR_LEN))),
    ),
))


# --- 3..6. SSE writers ---

def _call_sse_w(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_sse_no_ctl":
        b = _fresh("nc")
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target in ("mako_json_w_raw", "mako_json_w_u64", "mako_json_w_byte"):
        rc = _fresh("wrc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_sse_write_field":
        rc = _fresh("wfrc")
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_sse_write_comment",
    call_handler=_call_sse_w,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))

register_spec(ProofSpec(
    name="mako_sse_write_field",
    call_handler=_call_sse_w,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))

register_spec(ProofSpec(
    name="mako_sse_write_retry",
    call_handler=_call_sse_w,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_sse_write_event",
    call_handler=_call_sse_w,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 7. mako_sse_find_eol ---

def _setup_fe(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 8))
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_sse_find_eol",
    setup=_setup_fe,
    precond=lambda e: z3.ULE(e.regs[1], bv64(_MAX_LINE)),
    loops=(
        LoopInvariant(
            label=".Lsse_fe_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(e.regs[1], bv64(_MAX_LINE)),
                z3.ULE(st.regs[3], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 4),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0], e.regs[1]),
            z3.ULT(load_le(r.mem, e.regs[2], 8), r.regs[0]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 8. mako_sse_split_colon ---

def _setup_sc(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 8),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[3], 8),
        regions_disjoint(st.regs[2], 8, st.regs[3], 8),
    ])
    st.regions.extend([
        MemRegion("line", st.regs[0], st.regs[1], writable=False),
        MemRegion("voff", st.regs[2], bv64(8), writable=True),
        MemRegion("vlen", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_sse_split_colon",
    setup=_setup_sc,
    precond=lambda e: z3.ULE(e.regs[1], bv64(_MAX_LINE)),
    loops=(
        LoopInvariant(
            label=".Lsse_sc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(e.regs[1], bv64(_MAX_LINE)),
                z3.ULE(st.regs[4], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], e.regs[1]),
        z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
        z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
        load_le(r.mem, e.regs[2], 8) + load_le(r.mem, e.regs[3], 8) == e.regs[1],
    ),
))


# --- 9. mako_sse_classify_field ---

register_spec(ProofSpec(
    name="mako_sse_classify_field",
    setup=_setup_buf,
    precond=lambda e: z3.ULE(e.regs[1], bv64(_MAX_LINE)),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], bv64(2)),
        z3.ULE(r.regs[0], bv64(6)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 10. mako_sse_parse_line ---

def _setup_pl(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 32))
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(32), writable=True),
    ])


def _call_pl(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_sse_find_eol":
        cons = _fresh("cons")
        llen = _fresh("llen")
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(cons, bv64(1)), z3.ULE(cons, st.regs[1]), z3.ULT(llen, cons)),
            z3.And(cons == bv64(_ERR_BOUNDS), llen == bv64(0)),
        ))
        st.mem = store_le(st.mem, st.regs[2], llen, 8)
        st.regs[0] = cons
        return
    if target == "mako_sse_split_colon":
        cpos = _fresh("cpos")
        voff = _fresh("voff")
        vlen = _fresh("vlen")
        st.path_conds.append(z3.And(
            z3.ULE(cpos, st.regs[1]),
            z3.ULE(voff, st.regs[1]),
            z3.ULE(vlen, st.regs[1]),
            voff + vlen == st.regs[1],
        ))
        st.mem = store_le(st.mem, st.regs[2], voff, 8)
        st.mem = store_le(st.mem, st.regs[3], vlen, 8)
        st.regs[0] = cpos
        return
    if target == "mako_sse_classify_field":
        k = _fresh("kind")
        st.path_conds.append(z3.And(z3.UGE(k, bv64(2)), z3.ULE(k, bv64(6))))
        st.regs[0] = k
        return
    if target == "mako_dec_to_u64":
        rc = _fresh("drc")
        val = _fresh("dval")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, st.regs[2], val, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_sse_parse_line",
    setup=_setup_pl,
    precond=lambda e: z3.ULE(e.regs[1], bv64(_MAX_LINE)),
    call_handler=_call_pl,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0], e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(6)),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
