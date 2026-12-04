"""Formal verification specs for src/common/primitives/obs_events.S (26 functions)."""

import z3

from aarch64_sem import SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_IO = (1 << 64) - 12
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_ERR_FULL = (1 << 64) - 14

PROD_COUNT = 4
EVT_COUNT = 41
MAX_DATA_DEPTH = 16
SCHEMA_VER_BYTES = b"transaction-event/v1"

VAL_OK = 0
VAL_BAD_SCHEMA = 1
VAL_MISSING_ID = 2
VAL_FORBIDDEN_KEY = 3
VAL_DATA_TOO_DEEP = 4
VAL_BAD_PRODUCER = 5
VAL_BAD_EVENT_TYPE = 6
VAL_BAD_JSON = 7

OBSG_OPEN = 0
OBSG_GATED_CNT = 8
OBSG_SIZE = 16

OBSR_QUEUE_CAP = 0
OBSR_MAX_FILE_BYTES = 8
OBSR_MAX_FILES = 16
OBSR_CURRENT_SIZE = 24
OBSR_SIZE = 32

OBSQ_ENABLED = 0
OBSQ_CONNECTED = 8
OBSQ_CAP = 16
OBSQ_LEN = 24
OBSQ_SUBMITTED = 32
OBSQ_DROPPED_DIS = 40
OBSQ_DROPPED_BP = 48
OBSQ_DROPPED_DISC = 56
OBSQ_SIZE = 64

OBSE_SCHEMA = 0
OBSE_EVENT_ID = 16
OBSE_PRODUCER = 32
OBSE_EVENT_TYPE = 40
OBSE_TIME_MS = 48
OBSE_KEY_FLAGS = 56
OBSE_BLOCK_NUM = 64
OBSE_RESERVED = 72
OBSE_TX_HASH = 80
OBSE_DATA_JSON = 112
OBSE_SIZE = 128

SLICE_PTR = 0
SLICE_LEN = 8
SLICE_SIZE = 16
SHA256_CTX_SIZE = 112

PRODUCERS = [
    b"base-reth-node",
    b"base-builder",
    b"ingress-rpc",
    b"base-routing/proxyd",
]

EVENT_TYPES = [
    b"PROXY_RECEIVED",
    b"PROXY_REJECTED",
    b"PROXY_VALIDATION_ACCEPTED",
    b"PROXY_VALIDATION_REJECTED",
    b"PROXY_ROUTED_TO_BACKEND",
    b"PROXY_BACKEND_SUCCESS",
    b"PROXY_BACKEND_FAILURE",
    b"PROXY_INGRESS_RPC_ATTEMPT",
    b"PROXY_INGRESS_RPC_SUCCESS",
    b"PROXY_INGRESS_RPC_FAILURE",
    b"INGRESS_RECEIVED",
    b"SIMULATION_STARTED",
    b"SIMULATION_SUCCEEDED",
    b"SIMULATION_FAILED",
    b"INGRESS_METERING_SEND_ATTEMPT",
    b"INGRESS_METERING_SEND_SUCCESS",
    b"INGRESS_METERING_SEND_FAILURE",
    b"INGRESS_METERING_SEND_DROPPED",
    b"TXPOOL_PENDING",
    b"TXPOOL_QUEUED",
    b"TXPOOL_PENDING_TO_QUEUED",
    b"TXPOOL_QUEUED_TO_PENDING",
    b"TXPOOL_DROPPED",
    b"TXPOOL_REPLACED",
    b"TXPOOL_TRACKING_OVERFLOWED",
    b"TXPOOL_BUILDER_FORWARD_ATTEMPT",
    b"TXPOOL_BUILDER_FORWARD_SUCCESS",
    b"TXPOOL_BUILDER_FORWARD_FAILURE",
    b"TXPOOL_BUILDER_FORWARD_DROPPED",
    b"TXPOOL_BUILDER_CONSUMED",
    b"TXPOOL_VALIDATED_INSERT_ACCEPTED",
    b"TXPOOL_VALIDATED_INSERT_REJECTED",
    b"TXPOOL_SEND_RAW_TRANSACTION",
    b"TXPOOL_SEND_RAW_TRANSACTION_VALIDITY",
    b"BUILDER_CONSIDERED",
    b"BUILDER_ACCEPTED",
    b"BUILDER_REJECTED",
    b"BUILDER_DEFERRED",
    b"BUILDER_EXPIRED",
    b"BUILDER_INCLUDED",
    b"BUILDER_PAYLOAD_FINALIZED",
]

RETIRED_MASK = 0x000000202803FF81

FORBIDDEN_KEYS = [
    b"body",
    b"raw_tx",
    b"secret",
    b"api_key",
    b"secrets",
    b"headers",
    b"calldata",
    b"api_keys",
    b"raw_tx_bytes",
    b"request_body",
    b"authorization",
    b"raw_transaction",
    b"x-forwarded-for",
    b"forwarded_headers",
    b"raw_transaction_bytes",
]

_U64_MAX = bv64((1 << 64) - 1)


def _bv8(v):
    return z3.BitVecVal(v & 0xFF, 8)


def _pcond(st):
    return z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)


def _sat_add(a, b):
    s = a + b
    return z3.If(z3.ULT(s, a), _U64_MAX, s)


def _sat_inc(a):
    return _sat_add(a, bv64(1))


def _sat_sub(a, b):
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _to_lower_b(b8):
    return z3.If(z3.ULT(b8 - _bv8(0x41), _bv8(26)), b8 + _bv8(0x20), b8)


def _is_ws_b(b8):
    return z3.Or(b8 == _bv8(0x20), z3.ULT(b8 - _bv8(0x09), _bv8(5)))


def _bytes_match_mem(mem, ptr, expected: bytes):
    conds = []
    i = 0
    n = len(expected)
    while i + 8 <= n:
        w = int.from_bytes(expected[i : i + 8], "little")
        conds.append(load_le(mem, ptr + bv64(i), 8) == bv64(w))
        i += 8
    while i < n:
        conds.append(load_le(mem, ptr + bv64(i), 1) == _bv8(expected[i]))
        i += 1
    return z3.And(*conds) if conds else z3.BoolVal(True)


def _ci_match_literal(mem, ptr, expected_lower: bytes):
    conds = []
    for i, b in enumerate(expected_lower):
        conds.append(_to_lower_b(load_le(mem, ptr + bv64(i), 1)) == _bv8(b))
    return z3.And(*conds) if conds else z3.BoolVal(True)


# ---------------------------------------------------------------------------
# 1. mako_obs_producer_str
# ---------------------------------------------------------------------------
def _setup_prod_str(st: SymState):
    out = z3.BitVec("out", 64)
    st.regs[1] = out
    st.regions.append(MemRegion("out", out, bv64(SLICE_SIZE), writable=True))


def _post_prod_str(entry: SymState, ex: SymState):
    idx = entry.regs[0]
    out = entry.regs[1]
    ptr = load_le(ex.mem, out + bv64(SLICE_PTR), 8)
    ln = load_le(ex.mem, out + bv64(SLICE_LEN), 8)
    valid_cases = [
        z3.Implies(
            idx == bv64(k),
            z3.And(
                ex.regs[0] == bv64(MAKO_OK),
                ln == bv64(len(s)),
                _bytes_match_mem(ex.mem, ptr, s),
            ),
        )
        for k, s in enumerate(PRODUCERS)
    ]
    oob = z3.Implies(z3.UGE(idx, bv64(PROD_COUNT)), ex.regs[0] == bv64(MAKO_ERR_INVALID))
    return z3.And(*valid_cases, oob)


register_spec(
    ProofSpec(
        name="mako_obs_producer_str",
        setup=_setup_prod_str,
        postcond=_post_prod_str,
    )
)


# ---------------------------------------------------------------------------
# 2. mako_obs_event_type_str_lo, _hi, and mako_obs_event_type_str
# ---------------------------------------------------------------------------
def _setup_evt_str(st: SymState):
    out = z3.BitVec("out", 64)
    st.regs[1] = out
    st.regions.append(MemRegion("out", out, bv64(SLICE_SIZE), writable=True))


def _make_evt_half_post(items: list[bytes]):
    cnt = len(items)

    def _post(entry: SymState, ex: SymState):
        idx = entry.regs[0]
        out = entry.regs[1]
        ptr = load_le(ex.mem, out + bv64(SLICE_PTR), 8)
        ln = load_le(ex.mem, out + bv64(SLICE_LEN), 8)
        valid_cases = [
            z3.Implies(
                idx == bv64(k),
                z3.And(
                    ex.regs[0] == bv64(MAKO_OK),
                    ln == bv64(len(s)),
                    _bytes_match_mem(ex.mem, ptr, s),
                ),
            )
            for k, s in enumerate(items)
        ]
        oob = z3.Implies(z3.UGE(idx, bv64(cnt)), ex.regs[0] == bv64(MAKO_ERR_INVALID))
        return z3.And(*valid_cases, oob)

    return _post


register_spec(
    ProofSpec(
        name="mako_obs_event_type_str_lo",
        setup=_setup_evt_str,
        postcond=_make_evt_half_post(EVENT_TYPES[:20]),
    )
)

register_spec(
    ProofSpec(
        name="mako_obs_event_type_str_hi",
        setup=_setup_evt_str,
        postcond=_make_evt_half_post(EVENT_TYPES[20:]),
    )
)

_ES_CTX: dict = {}


def _setup_evt_disp(st: SymState):
    _ES_CTX.clear()
    _setup_evt_str(st)


def _call_evt_disp(st: SymState, target: str, obligations: list):
    pc = _pcond(st)
    idx = st.regs[0]
    out = st.regs[1]
    if target == "mako_obs_event_type_str_lo":
        obligations.append(("es_lo_bound", z3.Implies(pc, z3.ULT(idx, bv64(20)))))
        pp = z3.BitVec("es_lo_ptr", 64)
        pl = z3.BitVec("es_lo_len", 64)
        _ES_CTX["lo_ptr"] = pp
        _ES_CTX["lo_len"] = pl
        st.mem = store_le(st.mem, out + bv64(SLICE_PTR), pp, 8)
        st.mem = store_le(st.mem, out + bv64(SLICE_LEN), pl, 8)
        clobber_caller_saved(st, "es_lo")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_obs_event_type_str_hi":
        ok = z3.ULT(idx, bv64(21))
        pp = z3.BitVec("es_hi_ptr", 64)
        pl = z3.BitVec("es_hi_len", 64)
        _ES_CTX["hi_ptr"] = pp
        _ES_CTX["hi_len"] = pl
        st.mem = store_le(st.mem, out + bv64(SLICE_PTR), pp, 8)
        st.mem = store_le(st.mem, out + bv64(SLICE_LEN), pl, 8)
        clobber_caller_saved(st, "es_hi")
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_evt_disp(entry: SymState, ex: SymState):
    idx = entry.regs[0]
    out = entry.regs[1]
    ptr = load_le(ex.mem, out + bv64(SLICE_PTR), 8)
    ln = load_le(ex.mem, out + bv64(SLICE_LEN), 8)
    is_lo = z3.ULT(idx, bv64(20))
    is_hi = z3.And(z3.UGE(idx, bv64(20)), z3.ULT(idx, bv64(EVT_COUNT)))
    return z3.And(
        ex.regs[0] == z3.If(z3.ULT(idx, bv64(EVT_COUNT)), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)),
        z3.Implies(is_lo, z3.And(ptr == _ES_CTX["lo_ptr"], ln == _ES_CTX["lo_len"])),
        z3.Implies(is_hi, z3.And(ptr == _ES_CTX["hi_ptr"], ln == _ES_CTX["hi_len"])),
    )


register_spec(
    ProofSpec(
        name="mako_obs_event_type_str",
        setup=_setup_evt_disp,
        call_handler=_call_evt_disp,
        postcond=_post_evt_disp,
    )
)


# ---------------------------------------------------------------------------
# 3. mako_obs_event_type_is_retired
# ---------------------------------------------------------------------------
def _post_is_retired(entry: SymState, ex: SymState):
    e = entry.regs[0]
    exp = z3.If(
        z3.ULT(e, bv64(EVT_COUNT)),
        z3.LShR(bv64(RETIRED_MASK), e) & bv64(1),
        bv64(0),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_obs_event_type_is_retired",
        postcond=_post_is_retired,
    )
)


# ---------------------------------------------------------------------------
# 4. mako_obs_event_type_domain
# ---------------------------------------------------------------------------
def _post_evt_domain(entry: SymState, ex: SymState):
    e = entry.regs[0]
    exp = z3.If(
        z3.UGE(e, bv64(EVT_COUNT)),
        bv64(MAKO_ERR_INVALID),
        z3.If(
            z3.ULT(e, bv64(10)),
            bv64(3),
            z3.If(z3.ULT(e, bv64(18)), bv64(2), z3.If(z3.ULT(e, bv64(34)), bv64(0), bv64(1))),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_obs_event_type_domain",
        postcond=_post_evt_domain,
    )
)


# ---------------------------------------------------------------------------
# 5-7. MakoObsGate: init, set_open, try_pass
# ---------------------------------------------------------------------------
def _setup_gate(st: SymState):
    g = z3.BitVec("gate", 64)
    st.regs[0] = g
    st.regions.append(MemRegion("gate", g, bv64(OBSG_SIZE), writable=True))


def _post_gate_init(entry: SymState, ex: SymState):
    g = entry.regs[0]
    op = z3.If(entry.regs[1] != bv64(0), bv64(1), bv64(0))
    return z3.And(
        load_le(ex.mem, g + bv64(OBSG_OPEN), 8) == op,
        load_le(ex.mem, g + bv64(OBSG_GATED_CNT), 8) == bv64(0),
    )


def _post_gate_set_open(entry: SymState, ex: SymState):
    g = entry.regs[0]
    op = z3.If(entry.regs[1] != bv64(0), bv64(1), bv64(0))
    return z3.And(
        load_le(ex.mem, g + bv64(OBSG_OPEN), 8) == op,
        load_le(ex.mem, g + bv64(OBSG_GATED_CNT), 8)
        == load_le(entry.mem, g + bv64(OBSG_GATED_CNT), 8),
    )


def _post_gate_try_pass(entry: SymState, ex: SymState):
    g = entry.regs[0]
    op = load_le(entry.mem, g + bv64(OBSG_OPEN), 8)
    cnt = load_le(entry.mem, g + bv64(OBSG_GATED_CNT), 8)
    is_open = op != bv64(0)
    return z3.And(
        ex.regs[0] == z3.If(is_open, bv64(1), bv64(0)),
        load_le(ex.mem, g + bv64(OBSG_GATED_CNT), 8) == z3.If(is_open, cnt, _sat_inc(cnt)),
    )


register_spec(ProofSpec(name="mako_obs_gate_init", setup=_setup_gate, postcond=_post_gate_init))
register_spec(
    ProofSpec(name="mako_obs_gate_set_open", setup=_setup_gate, postcond=_post_gate_set_open)
)
register_spec(
    ProofSpec(name="mako_obs_gate_try_pass", setup=_setup_gate, postcond=_post_gate_try_pass)
)


# ---------------------------------------------------------------------------
# 8-10. MakoObsQueue: init, try_enqueue, dequeue
# ---------------------------------------------------------------------------
def _setup_queue(st: SymState):
    q = z3.BitVec("queue", 64)
    st.regs[0] = q
    st.regions.append(MemRegion("queue", q, bv64(OBSQ_SIZE), writable=True))


def _post_queue_init(entry: SymState, ex: SymState):
    q = entry.regs[0]
    en = z3.If(entry.regs[1] != bv64(0), bv64(1), bv64(0))
    cap = z3.If(entry.regs[2] == bv64(0), bv64(1), entry.regs[2])
    return z3.And(
        load_le(ex.mem, q + bv64(OBSQ_ENABLED), 8) == en,
        load_le(ex.mem, q + bv64(OBSQ_CONNECTED), 8) == en,
        load_le(ex.mem, q + bv64(OBSQ_CAP), 8) == cap,
        load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == bv64(0),
        load_le(ex.mem, q + bv64(OBSQ_SUBMITTED), 8) == bv64(0),
        load_le(ex.mem, q + bv64(OBSQ_DROPPED_DIS), 8) == bv64(0),
        load_le(ex.mem, q + bv64(OBSQ_DROPPED_BP), 8) == bv64(0),
        load_le(ex.mem, q + bv64(OBSQ_DROPPED_DISC), 8) == bv64(0),
    )


def _post_queue_try_enq(entry: SymState, ex: SymState):
    q = entry.regs[0]
    en = load_le(entry.mem, q + bv64(OBSQ_ENABLED), 8)
    conn = load_le(entry.mem, q + bv64(OBSQ_CONNECTED), 8)
    cap = load_le(entry.mem, q + bv64(OBSQ_CAP), 8)
    ln = load_le(entry.mem, q + bv64(OBSQ_LEN), 8)
    sub = load_le(entry.mem, q + bv64(OBSQ_SUBMITTED), 8)
    d_dis = load_le(entry.mem, q + bv64(OBSQ_DROPPED_DIS), 8)
    d_bp = load_le(entry.mem, q + bv64(OBSQ_DROPPED_BP), 8)
    d_disc = load_le(entry.mem, q + bv64(OBSQ_DROPPED_DISC), 8)

    c_dis = en == bv64(0)
    c_disc = z3.And(en != bv64(0), conn == bv64(0))
    c_full = z3.And(en != bv64(0), conn != bv64(0), z3.UGE(ln, cap))
    c_ok = z3.And(en != bv64(0), conn != bv64(0), z3.ULT(ln, cap))

    return z3.And(
        z3.Implies(
            c_dis,
            z3.And(
                ex.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(ex.mem, q + bv64(OBSQ_DROPPED_DIS), 8) == _sat_inc(d_dis),
                load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == ln,
            ),
        ),
        z3.Implies(
            c_disc,
            z3.And(
                ex.regs[0] == bv64(MAKO_ERR_IO),
                load_le(ex.mem, q + bv64(OBSQ_DROPPED_DISC), 8) == _sat_inc(d_disc),
                load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == ln,
            ),
        ),
        z3.Implies(
            c_full,
            z3.And(
                ex.regs[0] == bv64(MAKO_ERR_FULL),
                load_le(ex.mem, q + bv64(OBSQ_DROPPED_BP), 8) == _sat_inc(d_bp),
                load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == ln,
            ),
        ),
        z3.Implies(
            c_ok,
            z3.And(
                ex.regs[0] == bv64(MAKO_OK),
                load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == ln + bv64(1),
                load_le(ex.mem, q + bv64(OBSQ_SUBMITTED), 8) == _sat_inc(sub),
            ),
        ),
    )


def _post_queue_deq(entry: SymState, ex: SymState):
    q = entry.regs[0]
    ln = load_le(entry.mem, q + bv64(OBSQ_LEN), 8)
    empty = ln == bv64(0)
    return z3.And(
        ex.regs[0] == z3.If(empty, bv64(MAKO_ERR_NOT_FOUND), bv64(MAKO_OK)),
        load_le(ex.mem, q + bv64(OBSQ_LEN), 8) == z3.If(empty, bv64(0), ln - bv64(1)),
    )


register_spec(ProofSpec(name="mako_obs_queue_init", setup=_setup_queue, postcond=_post_queue_init))
register_spec(
    ProofSpec(name="mako_obs_queue_try_enqueue", setup=_setup_queue, postcond=_post_queue_try_enq)
)
register_spec(
    ProofSpec(name="mako_obs_queue_dequeue", setup=_setup_queue, postcond=_post_queue_deq)
)


# ---------------------------------------------------------------------------
# 11-14. MakoObsRollCfg: init, should_rotate, record_write, prune_count
# ---------------------------------------------------------------------------
def _setup_roll_w(st: SymState):
    c = z3.BitVec("cfg", 64)
    st.regs[0] = c
    st.regions.append(MemRegion("cfg", c, bv64(OBSR_SIZE), writable=True))


def _setup_roll_r(st: SymState):
    c = z3.BitVec("cfg", 64)
    st.regs[0] = c
    st.regions.append(MemRegion("cfg", c, bv64(OBSR_SIZE), writable=False))


def _post_roll_init(entry: SymState, ex: SymState):
    c = entry.regs[0]
    qcap = z3.If(entry.regs[1] == bv64(0), bv64(1), entry.regs[1])
    mfb = z3.If(entry.regs[2] == bv64(0), bv64(1), entry.regs[2])
    mfiles = z3.If(entry.regs[3] == bv64(0), bv64(1), entry.regs[3])
    return z3.And(
        load_le(ex.mem, c + bv64(OBSR_QUEUE_CAP), 8) == qcap,
        load_le(ex.mem, c + bv64(OBSR_MAX_FILE_BYTES), 8) == mfb,
        load_le(ex.mem, c + bv64(OBSR_MAX_FILES), 8) == mfiles,
        load_le(ex.mem, c + bv64(OBSR_CURRENT_SIZE), 8) == entry.regs[4],
    )


def _post_roll_should_rotate(entry: SymState, ex: SymState):
    c = entry.regs[0]
    inc = entry.regs[1]
    cur = load_le(entry.mem, c + bv64(OBSR_CURRENT_SIZE), 8)
    mfb = load_le(entry.mem, c + bv64(OBSR_MAX_FILE_BYTES), 8)
    rot = z3.And(cur != bv64(0), z3.UGT(_sat_add(cur, inc), mfb))
    return ex.regs[0] == z3.If(rot, bv64(1), bv64(0))


def _post_roll_record_write(entry: SymState, ex: SymState):
    c = entry.regs[0]
    n = entry.regs[1]
    cur = load_le(entry.mem, c + bv64(OBSR_CURRENT_SIZE), 8)
    nxt = _sat_add(cur, n)
    return z3.And(
        ex.regs[0] == nxt,
        load_le(ex.mem, c + bv64(OBSR_CURRENT_SIZE), 8) == nxt,
    )


def _post_roll_prune_count(entry: SymState, ex: SymState):
    c = entry.regs[0]
    rot_cnt = entry.regs[1]
    mfiles = load_le(entry.mem, c + bv64(OBSR_MAX_FILES), 8)
    keep = _sat_sub(mfiles, bv64(1))
    return ex.regs[0] == _sat_sub(rot_cnt, keep)


register_spec(ProofSpec(name="mako_obs_roll_init", setup=_setup_roll_w, postcond=_post_roll_init))
register_spec(
    ProofSpec(
        name="mako_obs_roll_should_rotate",
        setup=_setup_roll_r,
        postcond=_post_roll_should_rotate,
    )
)
register_spec(
    ProofSpec(
        name="mako_obs_roll_record_write",
        setup=_setup_roll_w,
        postcond=_post_roll_record_write,
    )
)
register_spec(
    ProofSpec(
        name="mako_obs_roll_prune_count",
        setup=_setup_roll_r,
        postcond=_post_roll_prune_count,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_obs_schema_version_ok
# ---------------------------------------------------------------------------
def _setup_schema_ver(st: SymState):
    buf = z3.BitVec("buf", 64)
    ln = z3.BitVec("len", 64)
    st.regs[0] = buf
    st.regs[1] = ln
    st.path_conds.append(z3.ULE(ln, bv64(4096)))
    st.regions.append(MemRegion("buf", buf, ln, writable=False))


def _post_schema_ver(entry: SymState, ex: SymState):
    buf = entry.regs[0]
    ln = entry.regs[1]
    w0 = int.from_bytes(SCHEMA_VER_BYTES[0:8], "little")
    w1 = int.from_bytes(SCHEMA_VER_BYTES[8:16], "little")
    w2 = int.from_bytes(SCHEMA_VER_BYTES[16:20], "little")
    ok = z3.And(
        ln == bv64(20),
        load_le(entry.mem, buf, 8) == bv64(w0),
        load_le(entry.mem, buf + bv64(8), 8) == bv64(w1),
        load_le(entry.mem, buf + bv64(16), 4) == z3.BitVecVal(w2, 32),
    )
    return ex.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_obs_schema_version_ok",
        setup=_setup_schema_ver,
        postcond=_post_schema_ver,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_obs_is_nonblank_ascii (leaf loop at 0x4)
# ---------------------------------------------------------------------------
def _setup_nonblank(st: SymState):
    buf = z3.BitVec("buf", 64)
    ln = z3.BitVec("len", 64)
    st.regs[0] = buf
    st.regs[1] = ln
    st.path_conds.append(z3.ULE(ln, bv64(1 << 20)))
    st.regions.append(MemRegion("buf", buf, ln, writable=False))


def _inv_nonblank(entry: SymState, st: SymState):
    buf = entry.regs[0]
    ln = entry.regs[1]
    idx = st.regs[2]
    k = z3.BitVec("nb_k", 64)
    return z3.And(
        st.regs[0] == buf,
        st.regs[1] == ln,
        z3.ULE(idx, ln),
        z3.ForAll([k], z3.Implies(z3.ULT(k, idx), _is_ws_b(load_le(entry.mem, buf + k, 1)))),
    )


def _var_nonblank(entry: SymState, st: SymState):
    return entry.regs[1] - st.regs[2]


def _post_nonblank(entry: SymState, ex: SymState):
    buf = entry.regs[0]
    ln = entry.regs[1]
    idx = ex.regs[2]
    k = z3.BitVec("nb_pk", 64)
    all_ws = z3.ForAll([k], z3.Implies(z3.ULT(k, ln), _is_ws_b(load_le(entry.mem, buf + k, 1))))
    found_non_ws = z3.And(
        z3.ULT(idx, ln),
        z3.Not(_is_ws_b(load_le(entry.mem, buf + idx, 1))),
    )
    return z3.And(
        z3.Or(ex.regs[0] == bv64(0), ex.regs[0] == bv64(1)),
        z3.Implies(ex.regs[0] == bv64(0), all_ws),
        z3.Implies(ex.regs[0] == bv64(1), found_non_ws),
    )


register_spec(
    ProofSpec(
        name="mako_obs_is_nonblank_ascii",
        setup=_setup_nonblank,
        loops=[
            LoopInvariant(
                label=".L_obs_nb_loop",
                invariant=_inv_nonblank,
                variant=_var_nonblank,
                havoc_regs=(2, 3, 4),
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_post_nonblank,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_obs_eq_ascii_ci (leaf loop at 0x4)
# ---------------------------------------------------------------------------
def _setup_eq_ci(st: SymState):
    a = z3.BitVec("a", 64)
    b = z3.BitVec("lower_b", 64)
    ln = z3.BitVec("len", 64)
    st.regs[0] = a
    st.regs[1] = b
    st.regs[2] = ln
    st.path_conds.append(z3.ULE(ln, bv64(1 << 20)))
    st.regions.append(MemRegion("a", a, ln, writable=False))
    st.regions.append(MemRegion("lower_b", b, ln, writable=False))


def _inv_eq_ci(entry: SymState, st: SymState):
    a = entry.regs[0]
    b = entry.regs[1]
    ln = entry.regs[2]
    idx = st.regs[3]
    k = z3.BitVec("ci_k", 64)
    return z3.And(
        st.regs[0] == a,
        st.regs[1] == b,
        st.regs[2] == ln,
        z3.ULE(idx, ln),
        z3.ForAll(
            [k],
            z3.Implies(
                z3.ULT(k, idx),
                _to_lower_b(load_le(entry.mem, a + k, 1)) == load_le(entry.mem, b + k, 1),
            ),
        ),
    )


def _var_eq_ci(entry: SymState, st: SymState):
    return entry.regs[2] - st.regs[3]


def _post_eq_ci(entry: SymState, ex: SymState):
    a = entry.regs[0]
    b = entry.regs[1]
    ln = entry.regs[2]
    idx = ex.regs[3]
    k = z3.BitVec("ci_pk", 64)
    all_eq = z3.ForAll(
        [k],
        z3.Implies(
            z3.ULT(k, ln),
            _to_lower_b(load_le(entry.mem, a + k, 1)) == load_le(entry.mem, b + k, 1),
        ),
    )
    mismatch = z3.And(
        z3.ULT(idx, ln),
        _to_lower_b(load_le(entry.mem, a + idx, 1)) != load_le(entry.mem, b + idx, 1),
    )
    return z3.And(
        z3.Or(ex.regs[0] == bv64(0), ex.regs[0] == bv64(1)),
        z3.Implies(ex.regs[0] == bv64(1), all_eq),
        z3.Implies(ex.regs[0] == bv64(0), mismatch),
    )


register_spec(
    ProofSpec(
        name="mako_obs_eq_ascii_ci",
        setup=_setup_eq_ci,
        loops=[
            LoopInvariant(
                label=".L_obs_ci_loop",
                invariant=_inv_eq_ci,
                variant=_var_eq_ci,
                havoc_regs=(3, 4, 5, 6, 7),
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_post_eq_ci,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_obs_is_forbidden_key
# ---------------------------------------------------------------------------
def _setup_forbid_key(st: SymState):
    key = z3.BitVec("key", 64)
    ln = z3.BitVec("len", 64)
    st.regs[0] = key
    st.regs[1] = ln
    st.path_conds.append(z3.ULE(ln, bv64(64)))
    st.regions.append(MemRegion("key", key, ln, writable=False))
    _FK_CTR[0] = 0


_FK_CTR = [0]
def _call_forbid_key(st: SymState, target: str, obligations: list):
    assert target == "mako_obs_eq_ascii_ci", f"unexpected call {target}"
    a = st.regs[0]
    b = st.regs[1]
    ln = st.regs[2]
    # All call sites dispatch on exact concrete length in {4,6,7,8,12,13,15,17,21}
    # Determine concrete length by inspecting path conditions
    concrete_len = None
    for cand in (4, 6, 7, 8, 12, 13, 15, 17, 21):
        s = z3.Solver()
        s.add(*st.path_conds)
        s.add(ln != bv64(cand))
        if s.check() == z3.unsat:
            concrete_len = cand
            break
    assert concrete_len is not None, "mako_obs_eq_ascii_ci called with non-concrete length"
    eqs = [
        _to_lower_b(load_le(st.mem, a + bv64(i), 1)) == load_le(st.mem, b + bv64(i), 1)
        for i in range(concrete_len)
    ]
    res = z3.If(z3.And(*eqs), bv64(1), bv64(0))
    _FK_CTR[0] += 1
    clobber_caller_saved(st, f"fk_{_FK_CTR[0]}")
    st.regs[0] = res


def _post_forbid_key(entry: SymState, ex: SymState):
    key = entry.regs[0]
    ln = entry.regs[1]
    any_match = z3.Or(
        *[
            z3.And(ln == bv64(len(fk)), _ci_match_literal(entry.mem, key, fk))
            for fk in FORBIDDEN_KEYS
        ]
    )
    return ex.regs[0] == z3.If(any_match, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_obs_is_forbidden_key",
        setup=_setup_forbid_key,
        call_handler=_call_forbid_key,
        postcond=_post_forbid_key,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_obs_scan_json_string (leaf loop at 0x18)
# ---------------------------------------------------------------------------
def _setup_scan_str(st: SymState):
    buf = z3.BitVec("buf", 64)
    ln = z3.BitVec("len", 64)
    pos = z3.BitVec("pos", 64)
    st.regs[0] = buf
    st.regs[1] = ln
    st.regs[2] = pos
    st.path_conds.append(z3.ULE(ln, bv64(1 << 20)))
    st.regions.append(MemRegion("buf", buf, ln, writable=False))


def _inv_scan_str(entry: SymState, st: SymState):
    buf = entry.regs[0]
    ln = entry.regs[1]
    pos0 = entry.regs[2]
    i = st.regs[2]
    return z3.And(
        st.regs[0] == buf,
        st.regs[1] == ln,
        z3.ULT(pos0, ln),
        load_le(entry.mem, buf + pos0, 1) == _bv8(0x22),
        z3.ULT(pos0, i),
        z3.ULE(i, ln),
    )


def _var_scan_str(entry: SymState, st: SymState):
    return entry.regs[1] - st.regs[2]


def _post_scan_str(entry: SymState, ex: SymState):
    buf = entry.regs[0]
    ln = entry.regs[1]
    pos0 = entry.regs[2]
    ret = ex.regs[0]
    ok = z3.And(
        z3.ULT(pos0, ret),
        z3.ULT(ret, ln),
        load_le(entry.mem, buf + pos0, 1) == _bv8(0x22),
        load_le(entry.mem, buf + ret, 1) == _bv8(0x22),
    )
    return z3.Or(ret == bv64(MAKO_ERR_INVALID), ok)


register_spec(
    ProofSpec(
        name="mako_obs_scan_json_string",
        setup=_setup_scan_str,
        loops=[
            LoopInvariant(
                label=".L_obs_sjs_loop",
                invariant=_inv_scan_str,
                variant=_var_scan_str,
                havoc_regs=(2, 3),
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_post_scan_str,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_obs_vdj_step_str
# ---------------------------------------------------------------------------
_VS_CTX = {}


def _setup_vdj_step_str(st: SymState):
    _VS_CTX.clear()
    buf = z3.BitVec("buf", 64)
    ln = z3.BitVec("len", 64)
    pos = z3.BitVec("pos", 64)
    depth = z3.BitVec("depth", 64)
    exp_key = z3.BitVec("expect_key", 64)
    out_np = z3.BitVec("out_next_pos", 64)
    st.regs[0] = buf
    st.regs[1] = ln
    st.regs[2] = pos
    st.regs[3] = depth
    st.regs[4] = exp_key
    st.regs[5] = out_np
    st.path_conds.append(z3.ULE(ln, bv64(1 << 20)))
    st.path_conds.append(z3.ULT(pos, ln))
    st.regions.append(MemRegion("buf", buf, ln, writable=False))
    st.regions.append(MemRegion("out_np", out_np, bv64(8), writable=True))


def _call_vdj_step_str(st: SymState, target: str, obligations: list):
    pc = _pcond(st)
    if target == "mako_obs_scan_json_string":
        end_v = z3.BitVec("vs_scan_end", 64)
        _VS_CTX["scan_end"] = end_v
        ok_scan = z3.And(z3.ULT(st.regs[2], end_v), z3.ULT(end_v, st.regs[1]))
        st.path_conds.append(z3.Or(end_v == bv64(MAKO_ERR_INVALID), ok_scan))
        clobber_caller_saved(st, "vs_scan")
        st.regs[0] = end_v
    elif target == "mako_obs_is_forbidden_key":
        obligations.append(
            (
                "vs_fk_args",
                z3.Implies(pc, z3.ULE(st.regs[1], bv64(1 << 20))),
            )
        )
        fk = z3.BitVec("vs_fk", 64)
        _VS_CTX["fk"] = fk
        st.path_conds.append(z3.Or(fk == bv64(0), fk == bv64(1)))
        clobber_caller_saved(st, "vs_fk")
        st.regs[0] = fk
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_vdj_step_str(entry: SymState, ex: SymState):
    pos = entry.regs[2]
    ln = entry.regs[1]
    depth = entry.regs[3]
    exp_key = entry.regs[4]
    out_np = entry.regs[5]
    ret = ex.regs[0]
    np = load_le(ex.mem, out_np, 8)
    end_v = _VS_CTX.get("scan_end")
    fk = _VS_CTX.get("fk")

    conds = [
        z3.Implies(depth == bv64(0), ret == bv64(VAL_BAD_JSON)),
        z3.Implies(
            ret == bv64(VAL_OK),
            z3.And(z3.ULT(pos, np), z3.ULE(np, ln)),
        ),
    ]
    if end_v is not None:
        conds.append(
            z3.Implies(
                z3.And(depth != bv64(0), end_v == bv64(MAKO_ERR_INVALID)),
                ret == bv64(VAL_BAD_JSON),
            )
        )
        conds.append(
            z3.Implies(
                z3.And(depth != bv64(0), end_v != bv64(MAKO_ERR_INVALID)),
                np == end_v + bv64(1),
            )
        )
        conds.append(
            z3.Implies(
                z3.And(depth != bv64(0), end_v != bv64(MAKO_ERR_INVALID), exp_key == bv64(0)),
                ret
                == z3.If(
                    z3.UGT(depth, bv64(MAX_DATA_DEPTH)),
                    bv64(VAL_DATA_TOO_DEEP),
                    bv64(VAL_OK),
                ),
            )
        )
    if end_v is not None and fk is not None:
        conds.append(
            z3.Implies(
                z3.And(depth != bv64(0), end_v != bv64(MAKO_ERR_INVALID), exp_key != bv64(0)),
                ret == z3.If(fk != bv64(0), bv64(VAL_FORBIDDEN_KEY), bv64(VAL_OK)),
            )
        )
    return z3.And(*conds)


register_spec(
    ProofSpec(
        name="mako_obs_vdj_step_str",
        setup=_setup_vdj_step_str,
        call_handler=_call_vdj_step_str,
        postcond=_post_vdj_step_str,
    )
)


# ---------------------------------------------------------------------------
# 21. mako_obs_vdj_step_byte
# ---------------------------------------------------------------------------
def _setup_vdj_step_byte(st: SymState):
    stk = z3.BitVec("stack", 64)
    dep_p = z3.BitVec("depth_io", 64)
    ek_p = z3.BitVec("ek_io", 64)
    st.regs[1] = stk
    st.regs[2] = dep_p
    st.regs[3] = ek_p
    st.regions.append(MemRegion("stack", stk, bv64(24), writable=True))
    st.regions.append(MemRegion("depth_io", dep_p, bv64(8), writable=True))
    st.regions.append(MemRegion("ek_io", ek_p, bv64(8), writable=True))
    st.path_conds.append(z3.ULE(st.regs[0], bv64(0xFF)))
    st.path_conds.append(z3.Or(z3.ULE(stk + bv64(24), dep_p), z3.ULE(dep_p + bv64(8), stk)))
    st.path_conds.append(z3.Or(z3.ULE(stk + bv64(24), ek_p), z3.ULE(ek_p + bv64(8), stk)))
    st.path_conds.append(z3.Or(z3.ULE(dep_p + bv64(8), ek_p), z3.ULE(ek_p + bv64(8), dep_p)))
    dep0 = load_le(st.mem, dep_p, 8)
    ek0 = load_le(st.mem, ek_p, 8)
    st.path_conds.append(z3.ULE(dep0, bv64(MAX_DATA_DEPTH + 1)))
    st.path_conds.append(z3.ULE(ek0, bv64(1)))


def _post_vdj_step_byte(entry: SymState, ex: SymState):
    ch = z3.Extract(7, 0, entry.regs[0])
    stk = entry.regs[1]
    dep_p = entry.regs[2]
    ek_p = entry.regs[3]
    d0 = load_le(entry.mem, dep_p, 8)
    d1 = load_le(ex.mem, dep_p, 8)
    ek1 = load_le(ex.mem, ek_p, 8)
    ret = ex.regs[0]

    is_ws = z3.Or(ch == _bv8(0x20), ch == _bv8(0x09), ch == _bv8(0x0A), ch == _bv8(0x0D))
    top_prev = load_le(entry.mem, stk + (d0 - bv64(1)), 1)

    return z3.And(
        z3.Or(ret == bv64(VAL_OK), ret == bv64(VAL_DATA_TOO_DEEP), ret == bv64(VAL_BAD_JSON)),
        z3.ULE(d1, bv64(MAX_DATA_DEPTH + 1)),
        z3.ULE(ek1, bv64(1)),
        z3.Implies(is_ws, z3.And(ret == bv64(VAL_OK), d1 == d0)),
        z3.Implies(
            ch == _bv8(0x7B),
            z3.If(
                z3.UGT(d0, bv64(MAX_DATA_DEPTH)),
                ret == bv64(VAL_DATA_TOO_DEEP),
                z3.And(
                    ret == bv64(VAL_OK),
                    d1 == d0 + bv64(1),
                    ek1 == bv64(1),
                    load_le(ex.mem, stk + d0, 1) == _bv8(1),
                ),
            ),
        ),
        z3.Implies(
            ch == _bv8(0x5B),
            z3.If(
                d0 == bv64(0),
                ret == bv64(VAL_BAD_JSON),
                z3.If(
                    z3.UGT(d0, bv64(MAX_DATA_DEPTH)),
                    ret == bv64(VAL_DATA_TOO_DEEP),
                    z3.And(
                        ret == bv64(VAL_OK),
                        d1 == d0 + bv64(1),
                        ek1 == bv64(0),
                        load_le(ex.mem, stk + d0, 1) == _bv8(2),
                    ),
                ),
            ),
        ),
        z3.Implies(
            ch == _bv8(0x7D),
            z3.If(
                z3.Or(d0 == bv64(0), top_prev != _bv8(1)),
                ret == bv64(VAL_BAD_JSON),
                z3.And(ret == bv64(VAL_OK), d1 == d0 - bv64(1), ek1 == bv64(0)),
            ),
        ),
        z3.Implies(
            ch == _bv8(0x5D),
            z3.If(
                z3.Or(d0 == bv64(0), top_prev != _bv8(2)),
                ret == bv64(VAL_BAD_JSON),
                z3.And(ret == bv64(VAL_OK), d1 == d0 - bv64(1), ek1 == bv64(0)),
            ),
        ),
        z3.Implies(
            ch == _bv8(0x2C),
            z3.If(
                d0 == bv64(0),
                ret == bv64(VAL_BAD_JSON),
                z3.And(
                    ret == bv64(VAL_OK),
                    d1 == d0,
                    ek1 == z3.If(top_prev == _bv8(1), bv64(1), bv64(0)),
                ),
            ),
        ),
        z3.Implies(
            ch == _bv8(0x3A),
            z3.If(
                d0 == bv64(0),
                ret == bv64(VAL_BAD_JSON),
                z3.And(ret == bv64(VAL_OK), d1 == d0, ek1 == bv64(0)),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_obs_vdj_step_byte",
        setup=_setup_vdj_step_byte,
        postcond=_post_vdj_step_byte,
    )
)


# ---------------------------------------------------------------------------
# 22. mako_obs_validate_data_json (loop at 0x28)
# ---------------------------------------------------------------------------
_VDJ_CTR = [0]


def _setup_vdj(st: SymState):
    _VDJ_CTR[0] = 0
    buf = z3.BitVec("buf", 64)
    ln = z3.BitVec("len", 64)
    st.regs[0] = buf
    st.regs[1] = ln
    st.path_conds.append(z3.ULE(ln, bv64(1 << 20)))
    st.regions.append(MemRegion("buf", buf, ln, writable=False))


def _inv_vdj(entry: SymState, st: SymState):
    sp0 = entry.sp - bv64(96)
    dep = load_le(st.mem, sp0 + bv64(48), 8)
    ek = load_le(st.mem, sp0 + bv64(56), 8)
    return z3.And(
        st.sp == sp0,
        st.regs[19] == entry.regs[0],
        st.regs[20] == entry.regs[1],
        st.regs[22] == sp0 + bv64(64),
        z3.ULE(st.regs[21], entry.regs[1]),
        z3.ULE(dep, bv64(MAX_DATA_DEPTH + 1)),
        z3.ULE(ek, bv64(1)),
        load_le(st.mem, sp0 + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, sp0 + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, sp0 + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, sp0 + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, sp0 + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, sp0 + bv64(40), 8) == entry.regs[22],
    )


def _var_vdj(entry: SymState, st: SymState):
    return entry.regs[1] - st.regs[21]


def _call_vdj(st: SymState, target: str, obligations: list):
    _VDJ_CTR[0] += 1
    cid = _VDJ_CTR[0]
    pc = _pcond(st)
    if target == "mako_obs_vdj_step_byte":
        stk = st.regs[1]
        dep_p = st.regs[2]
        ek_p = st.regs[3]
        d0 = load_le(st.mem, dep_p, 8)
        obligations.append(
            (f"vdj_depth_{cid}", z3.Implies(pc, z3.ULE(d0, bv64(MAX_DATA_DEPTH + 1))))
        )
        rc = z3.BitVec(f"vdj_brc_{cid}", 64)
        d1 = z3.BitVec(f"vdj_bd1_{cid}", 64)
        ek1 = z3.BitVec(f"vdj_bek1_{cid}", 64)
        sb = z3.BitVec(f"vdj_bsb_{cid}", 8)
        st.path_conds.append(
            z3.Or(rc == bv64(VAL_OK), rc == bv64(VAL_DATA_TOO_DEEP), rc == bv64(VAL_BAD_JSON))
        )
        st.path_conds.append(z3.ULE(d1, bv64(MAX_DATA_DEPTH + 1)))
        st.path_conds.append(z3.ULE(ek1, bv64(1)))
        st.mem = store_le(st.mem, dep_p, d1, 8)
        st.mem = store_le(st.mem, ek_p, ek1, 8)
        st.mem = store_le(st.mem, stk, sb, 1)
        clobber_caller_saved(st, f"vdj_b_{cid}")
        st.regs[0] = rc
    elif target == "mako_obs_vdj_step_str":
        ln = st.regs[1]
        pos = st.regs[2]
        out_np = st.regs[5]
        obligations.append((f"vdj_pos_{cid}", z3.Implies(pc, z3.ULT(pos, ln))))
        rc = z3.BitVec(f"vdj_src_{cid}", 64)
        np = z3.BitVec(f"vdj_snp_{cid}", 64)
        st.path_conds.append(
            z3.Or(
                rc == bv64(VAL_OK),
                rc == bv64(VAL_FORBIDDEN_KEY),
                rc == bv64(VAL_DATA_TOO_DEEP),
                rc == bv64(VAL_BAD_JSON),
            )
        )
        st.path_conds.append(
            z3.Implies(rc == bv64(VAL_OK), z3.And(z3.ULT(pos, np), z3.ULE(np, ln)))
        )
        st.mem = store_le(st.mem, out_np, np, 8)
        clobber_caller_saved(st, f"vdj_s_{cid}")
        st.regs[0] = rc
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_vdj(entry: SymState, ex: SymState):
    ret = ex.regs[0]
    return z3.Or(
        ret == bv64(VAL_OK),
        ret == bv64(VAL_FORBIDDEN_KEY),
        ret == bv64(VAL_DATA_TOO_DEEP),
        ret == bv64(VAL_BAD_JSON),
    )


register_spec(
    ProofSpec(
        name="mako_obs_validate_data_json",
        setup=_setup_vdj,
        call_handler=_call_vdj,
        loops=[
            LoopInvariant(
                label=".L_obs_vdj_loop",
                invariant=_inv_vdj,
                variant=_var_vdj,
                havoc_regs=tuple(range(19)) + (21, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_post_vdj,
    )
)


# ---------------------------------------------------------------------------
# 23. mako_obs_has_join_key
# ---------------------------------------------------------------------------
def _setup_event_r(st: SymState):
    ev = z3.BitVec("ev", 64)
    st.regs[0] = ev
    st.regions.append(MemRegion("ev", ev, bv64(OBSE_SIZE), writable=False))


def _post_has_join_key(entry: SymState, ex: SymState):
    flags = load_le(entry.mem, entry.regs[0] + bv64(OBSE_KEY_FLAGS), 8)
    return ex.regs[0] == z3.If((flags & bv64(0x0F)) != bv64(0), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_obs_has_join_key",
        setup=_setup_event_r,
        postcond=_post_has_join_key,
    )
)


# ---------------------------------------------------------------------------
# 24. mako_obs_validate_envelope
# ---------------------------------------------------------------------------
_VE_CTX = {}


def _setup_val_env(st: SymState):
    _VE_CTX.clear()
    ev = z3.BitVec("ev", 64)
    st.regs[0] = ev
    st.regions.append(MemRegion("ev", ev, bv64(OBSE_SIZE), writable=False))


def _call_val_env(st: SymState, target: str, obligations: list):
    if target == "mako_obs_schema_version_ok":
        v = z3.BitVec("ve_sv", 64)
        _VE_CTX["sv"] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        clobber_caller_saved(st, "ve_sv")
        st.regs[0] = v
    elif target == "mako_obs_is_nonblank_ascii":
        v = z3.BitVec("ve_nb", 64)
        _VE_CTX["nb"] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        clobber_caller_saved(st, "ve_nb")
        st.regs[0] = v
    elif target == "mako_obs_validate_data_json":
        v = z3.BitVec("ve_dj", 64)
        _VE_CTX["dj"] = v
        st.path_conds.append(
            z3.Or(
                v == bv64(VAL_OK),
                v == bv64(VAL_FORBIDDEN_KEY),
                v == bv64(VAL_DATA_TOO_DEEP),
                v == bv64(VAL_BAD_JSON),
            )
        )
        clobber_caller_saved(st, "ve_dj")
        st.regs[0] = v
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_val_env(entry: SymState, ex: SymState):
    ev = entry.regs[0]
    prod = load_le(entry.mem, ev + bv64(OBSE_PRODUCER), 8)
    evt = load_le(entry.mem, ev + bv64(OBSE_EVENT_TYPE), 8)
    dlen = load_le(entry.mem, ev + bv64(OBSE_DATA_JSON + SLICE_LEN), 8)
    sv = _VE_CTX.get("sv", bv64(0))
    nb = _VE_CTX.get("nb", bv64(0))
    dj = _VE_CTX.get("dj", bv64(VAL_OK))
    exp = z3.If(
        sv == bv64(0),
        bv64(VAL_BAD_SCHEMA),
        z3.If(
            nb == bv64(0),
            bv64(VAL_MISSING_ID),
            z3.If(
                z3.UGE(prod, bv64(PROD_COUNT)),
                bv64(VAL_BAD_PRODUCER),
                z3.If(
                    z3.UGE(evt, bv64(EVT_COUNT)),
                    bv64(VAL_BAD_EVENT_TYPE),
                    z3.If(dlen == bv64(0), bv64(VAL_OK), dj),
                ),
            ),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_obs_validate_envelope",
        setup=_setup_val_env,
        call_handler=_call_val_env,
        postcond=_post_val_env,
    )
)


# ---------------------------------------------------------------------------
# 25. mako_obs_event_id_init
# ---------------------------------------------------------------------------
_EID_CTX = {}


def _setup_eid_init(st: SymState):
    _EID_CTX.clear()
    ctx = z3.BitVec("sha_ctx", 64)
    st.regs[0] = ctx
    st.regions.append(MemRegion("sha_ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True))


def _call_eid_init(st: SymState, target: str, obligations: list):
    pc = _pcond(st)
    if target == "mako_obs_producer_str":
        p = st.regs[0]
        out = st.regs[1]
        ok = z3.ULT(p, bv64(PROD_COUNT))
        pp = z3.BitVec("eid_pptr", 64)
        pl = z3.BitVec("eid_plen", 64)
        _EID_CTX["pptr"] = pp
        _EID_CTX["plen"] = pl
        st.mem = store_le(st.mem, out + bv64(SLICE_PTR), pp, 8)
        st.mem = store_le(st.mem, out + bv64(SLICE_LEN), pl, 8)
        clobber_caller_saved(st, "eid_prod")
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
    elif target == "mako_obs_event_type_str":
        e = st.regs[0]
        out = st.regs[1]
        ok = z3.ULT(e, bv64(EVT_COUNT))
        ep = z3.BitVec("eid_eptr", 64)
        el = z3.BitVec("eid_elen", 64)
        _EID_CTX["eptr"] = ep
        _EID_CTX["elen"] = el
        st.mem = store_le(st.mem, out + bv64(SLICE_PTR), ep, 8)
        st.mem = store_le(st.mem, out + bv64(SLICE_LEN), el, 8)
        clobber_caller_saved(st, "eid_evt")
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
    elif target == "mako_sha256_init":
        tag = z3.BitVec("eid_s0", 64)
        _EID_CTX["s0"] = tag
        st.mem = store_le(st.mem, st.regs[0], tag, 8)
        clobber_caller_saved(st, "eid_s0")
    elif target == "mako_sc_event_id_part":
        n = _EID_CTX.get("parts", 0) + 1
        _EID_CTX["parts"] = n
        if n == 1:
            obligations.append(
                (
                    "eid_part_producer",
                    z3.Implies(
                        pc,
                        z3.And(
                            st.regs[2] == bv64(8),
                            _bytes_match_mem(st.mem, st.regs[1], b"producer"),
                            st.regs[3] == _EID_CTX["pptr"],
                            st.regs[4] == _EID_CTX["plen"],
                        ),
                    ),
                )
            )
        elif n == 2:
            obligations.append(
                (
                    "eid_part_event_type",
                    z3.Implies(
                        pc,
                        z3.And(
                            st.regs[2] == bv64(10),
                            _bytes_match_mem(st.mem, st.regs[1], b"event_type"),
                            st.regs[3] == _EID_CTX["eptr"],
                            st.regs[4] == _EID_CTX["elen"],
                        ),
                    ),
                )
            )
        else:
            raise AssertionError("too many mako_sc_event_id_part calls")
        tag = z3.BitVec(f"eid_p{n}", 64)
        _EID_CTX[f"p{n}"] = tag
        st.mem = store_le(st.mem, st.regs[0], tag, 8)
        clobber_caller_saved(st, f"eid_p{n}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_eid_init(entry: SymState, ex: SymState):
    ctx = entry.regs[0]
    ok = z3.And(z3.ULT(entry.regs[1], bv64(PROD_COUNT)), z3.ULT(entry.regs[2], bv64(EVT_COUNT)))
    p2 = _EID_CTX.get("p2", bv64(0))
    return z3.And(
        ex.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(ok), load_le(ex.mem, ctx, 8) == load_le(entry.mem, ctx, 8)),
        z3.Implies(ok, load_le(ex.mem, ctx, 8) == p2),
    )


register_spec(
    ProofSpec(
        name="mako_obs_event_id_init",
        setup=_setup_eid_init,
        call_handler=_call_eid_init,
        postcond=_post_eid_init,
    )
)


# ---------------------------------------------------------------------------
# 26. mako_obs_event_id_finish
# ---------------------------------------------------------------------------
_EIDF_CTX = {}


def _setup_eid_fin(st: SymState):
    _EIDF_CTX.clear()
    ctx = z3.BitVec("sha_ctx", 64)
    out = z3.BitVec("out66", 64)
    st.regs[0] = ctx
    st.regs[1] = out
    st.regions.append(MemRegion("sha_ctx", ctx, bv64(SHA256_CTX_SIZE), writable=True))
    st.regions.append(MemRegion("out66", out, bv64(66), writable=True))


def _call_eid_fin(st: SymState, target: str, obligations: list):
    pc = _pcond(st)
    if target == "mako_sha256_final":
        dig = [z3.BitVec(f"eidf_d{i}", 64) for i in range(4)]
        _EIDF_CTX["dig"] = dig
        for i in range(4):
            st.mem = store_le(st.mem, st.regs[1] + bv64(i * 8), dig[i], 8)
        clobber_caller_saved(st, "eidf_sha")
    elif target == "mako_b256_to_hex":
        dig = _EIDF_CTX["dig"]
        for i in range(4):
            obligations.append(
                (
                    f"eidf_dig_{i}",
                    z3.Implies(pc, load_le(st.mem, st.regs[1] + bv64(i * 8), 8) == dig[i]),
                )
            )
        out = st.regs[0]
        h0 = z3.BitVec("eidf_h0", 64)
        _EIDF_CTX["h0"] = h0
        st.mem = store_le(st.mem, out, h0, 8)
        clobber_caller_saved(st, "eidf_hex")
        st.regs[0] = bv64(66)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_eid_fin(entry: SymState, ex: SymState):
    return z3.And(
        ex.regs[0] == bv64(66),
        load_le(ex.mem, entry.regs[1], 8) == _EIDF_CTX["h0"],
    )


register_spec(
    ProofSpec(
        name="mako_obs_event_id_finish",
        setup=_setup_eid_fin,
        call_handler=_call_eid_fin,
        postcond=_post_eid_fin,
    )
)
