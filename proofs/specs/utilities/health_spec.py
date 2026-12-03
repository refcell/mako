"""100% formal machine-code proofs for src/utilities/health/health.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_BOUNDS = (1 << 64) - 4

_OFF_READY = 0
_OFF_LIVENESS = 8
_OFF_READY_OK = 16
_OFF_READY_NA = 24
_STATE_SIZE = 32

_HTTP_REQ_SIZE = 80
_HTTP_REQ_PATH_OFF = 8
_HTTP_REQ_PATH_LEN = 16
_JSON_W_SIZE = 24

_ROUTE_PASSTHROUGH = 0
_ROUTE_HEALTHZ = 1
_ROUTE_READYZ = 2
_ROUTE_METRICS = 3
_ROUTE_ALB_ROOT = 4
_ROUTE_METHOD_ERR = 5


def _setup_rodata(st: SymState) -> None:
    st.regions.append(MemRegion("rodata", bv64(0x10000), bv64(0x10000), writable=False))


def _setup_state_w(st: SymState) -> None:
    st.regions.append(MemRegion("health_st", st.regs[0], bv64(_STATE_SIZE), writable=True))


def _setup_state_r(st: SymState) -> None:
    st.regions.append(MemRegion("health_st", st.regs[0], bv64(_STATE_SIZE), writable=False))


# --- 1. mako_health_init ---

register_spec(ProofSpec(
    name="mako_health_init",
    setup=_setup_state_w,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_OFF_READY), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_OFF_LIVENESS), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_OFF_READY_OK), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_OFF_READY_NA), 8) == bv64(0),
    ),
))


# --- 2. mako_health_set_ready ---

register_spec(ProofSpec(
    name="mako_health_set_ready",
    setup=_setup_state_w,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(_OFF_READY), 8)
    == z3.If(e.regs[1] != bv64(0), bv64(1), bv64(0)),
))


# --- 3. mako_health_is_ready ---

register_spec(ProofSpec(
    name="mako_health_is_ready",
    setup=_setup_state_r,
    postcond=lambda e, r: z3.And(
        r.regs[0]
        == z3.If(load_le(e.mem, e.regs[0] + bv64(_OFF_READY), 8) != bv64(0), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_health_match_path ---

def _setup_match_path(st: SymState) -> None:
    buf, off, length = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.extend([
        z3.ULE(off, bv64(1 << 40)),
        z3.ULE(length, bv64(1 << 40)),
    ])
    st.regions.append(MemRegion("req_buf", buf, off + length, writable=False))


def _post_match_path(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0] + e.regs[1]
    ln = e.regs[2]
    is_slash = z3.And(ln == bv64(1), load_le(e.mem, p, 1) == z3.BitVecVal(ord("/"), 8))
    is_slash_q = z3.And(ln == bv64(2), load_le(e.mem, p, 2) == z3.BitVecVal(0x3F2F, 16))
    is_readyz = z3.And(
        ln == bv64(7),
        load_le(e.mem, p, 4) == z3.BitVecVal(0x6165722F, 32),
        load_le(e.mem, p + bv64(4), 2) == z3.BitVecVal(0x7964, 16),
        load_le(e.mem, p + bv64(6), 1) == z3.BitVecVal(ord("z"), 8),
    )
    is_healthz = z3.And(ln == bv64(8), load_le(e.mem, p, 8) == bv64(0x7A68746C6165682F))
    is_metrics = z3.And(ln == bv64(8), load_le(e.mem, p, 8) == bv64(0x7363697274656D2F))
    expected = z3.If(
        z3.Or(is_slash, is_slash_q),
        bv64(_ROUTE_ALB_ROOT),
        z3.If(
            is_readyz,
            bv64(_ROUTE_READYZ),
            z3.If(
                is_healthz,
                bv64(_ROUTE_HEALTHZ),
                z3.If(is_metrics, bv64(_ROUTE_METRICS), bv64(_ROUTE_PASSTHROUGH)),
            ),
        ),
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_health_match_path",
    setup=_setup_match_path,
    postcond=_post_match_path,
))


# --- Compositional call handler for health.S ---

def _health_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_health_match_path":
        clobber_caller_saved(st, f"hmp_{st.steps}")
        rc = z3.BitVec(f"hmp_rc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(rc, bv64(_ROUTE_ALB_ROOT)))
        st.regs[0] = rc
        return
    if target == "mako_health_classify":
        clobber_caller_saved(st, f"hc_{st.steps}")
        rc = z3.BitVec(f"hc_rc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(rc, bv64(_ROUTE_METHOD_ERR)))
        st.regs[0] = rc
        return
    if target == "mako_http_write_response":
        clobber_caller_saved(st, f"hwr_{st.steps}")
        rc = z3.BitVec(f"hwr_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.And(rc > bv64(0), z3.ULE(rc, bv64(1 << 40))),
                                   rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target in ("mako_rpc_write_id_pfx", "mako_json_w_raw", "mako_json_w_str"):
        clobber_caller_saved(st, f"hw_{st.steps}")
        rc = z3.BitVec(f"hw_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in health_spec: {target}")


# --- 5. mako_health_classify ---

def _setup_classify(st: SymState) -> None:
    req = st.regs[1]
    st.regions.append(MemRegion("http_req", req, bv64(_HTTP_REQ_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_health_classify",
    setup=_setup_classify,
    call_handler=_health_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_ROUTE_METHOD_ERR)),
))


# --- 6. mako_health_handle_http ---

def _setup_handle_http(st: SymState) -> None:
    _setup_rodata(st)
    st.regions.append(MemRegion("health_st", st.regs[0], bv64(_STATE_SIZE), writable=True))


def _post_handle_http(e: SymState, r: SymState) -> z3.BoolRef:
    # Return value is 0 (PASSTHROUGH), >0 (bytes written), or MAKO_ERR_BOUNDS.
    # Counters are monotonically non-decreasing (overflow-saturated).
    liv0 = load_le(e.mem, e.regs[0] + bv64(_OFF_LIVENESS), 8)
    liv1 = load_le(r.mem, e.regs[0] + bv64(_OFF_LIVENESS), 8)
    rok0 = load_le(e.mem, e.regs[0] + bv64(_OFF_READY_OK), 8)
    rok1 = load_le(r.mem, e.regs[0] + bv64(_OFF_READY_OK), 8)
    rna0 = load_le(e.mem, e.regs[0] + bv64(_OFF_READY_NA), 8)
    rna1 = load_le(r.mem, e.regs[0] + bv64(_OFF_READY_NA), 8)
    return z3.And(
        z3.Or(
            r.regs[0] == bv64(0),
            z3.And(r.regs[0] > bv64(0), z3.ULE(r.regs[0], bv64(1 << 40))),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        z3.UGE(liv1, liv0),
        z3.UGE(rok1, rok0),
        z3.UGE(rna1, rna0),
    )


register_spec(ProofSpec(
    name="mako_health_handle_http",
    setup=_setup_handle_http,
    call_handler=_health_call_handler,
    postcond=_post_handle_http,
))


# --- 7. mako_health_write_rpc_result ---

def _setup_write_rpc(st: SymState) -> None:
    _setup_rodata(st)
    st.regions.append(MemRegion("json_w", st.regs[0], bv64(_JSON_W_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_health_write_rpc_result",
    setup=_setup_write_rpc,
    call_handler=_health_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))
