"""Formal Z3 verification specs for src/common/consensus/sidecar.S (20/20 functions)."""

from __future__ import annotations

import z3

from aarch64_sem import check_mem_access
from spec_api import (
    MemRegion,
    ProofSpec,
    SymState,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)


def bv8(x: int):
    return z3.BitVecVal(x & 0xFF, 8)


# Error codes & constants matching include/mako/errno.inc & layout.inc
MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64((-1) & ((1 << 64) - 1))
MAKO_ERR_BOUNDS = bv64((-4) & ((1 << 64) - 1))
MAKO_ERR_RLP_SYNTAX = bv64((-5) & ((1 << 64) - 1))
MAKO_ERR_RLP_CANON = bv64((-6) & ((1 << 64) - 1))

MAX_DECOMP_ENV = 10485760
MAX_TXS_PER_PAYLOAD = 1048576
MAX_EXTRA_DATA = 32

V1_FIXED, V2_FIXED, V3_FIXED, V4_FIXED = 508, 512, 528, 560
V1_PREFIX, V2_PREFIX, V3_PREFIX, V4_PREFIX = 65, 65, 97, 97
EXTRA_DATA_OFF = 436
TXS_OFF = 504
WITHDRAWALS_OFF = 508

SIDECAR_NONE, SIDECAR_V3, SIDECAR_V4 = 0, 1, 2
SC_KIND, SC_BEACON_ROOT, SC_REQUESTS_HASH, SC_SIZE = 0, 8, 40, 72

VALID_OK = 0
VALID_BAD_VERSION = 1
VALID_NONEMPTY_BLOBS = 2
VALID_NONEMPTY_REQS = 3
VALID_KIND_MISMATCH = 4
VALID_BAD_REQ_HASH = 5

PREADY_ID, PREADY_PARENT, PREADY_SIZE = 0, 8, 40
SSZENV_SIZE = 48

_CTX = {}


def _version_fixed_expr(v):
    return z3.If(
        v == bv64(1), bv64(V1_FIXED),
        z3.If(
            v == bv64(2), bv64(V2_FIXED),
            z3.If(
                v == bv64(3), bv64(V3_FIXED),
                z3.If(v == bv64(4), bv64(V4_FIXED), MAKO_ERR_INVALID),
            ),
        ),
    )


def _version_prefix_expr(v):
    return z3.If(
        z3.Or(v == bv64(1), v == bv64(2)), bv64(V1_PREFIX),
        z3.If(z3.Or(v == bv64(3), v == bv64(4)), bv64(V3_PREFIX), MAKO_ERR_INVALID),
    )


# ---------------------------------------------------------------------------
# 1-6. Version metadata, decompressed length & withdrawals bounds
# ---------------------------------------------------------------------------
def _setup_u64_1(st: SymState):
    _CTX.clear()
    _CTX["x0"] = st.regs[0]


register_spec(ProofSpec(
    name="mako_sc_version_fixed_len",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == _version_fixed_expr(_CTX["x0"]),
))

register_spec(ProofSpec(
    name="mako_sc_version_prefix_len",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == _version_prefix_expr(_CTX["x0"]),
))

register_spec(ProofSpec(
    name="mako_sc_version_has_withdrawals",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        z3.Or(_CTX["x0"] == bv64(2), _CTX["x0"] == bv64(3), _CTX["x0"] == bv64(4)),
        bv64(1), bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_sc_version_has_beacon_root",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        z3.Or(_CTX["x0"] == bv64(3), _CTX["x0"] == bv64(4)),
        bv64(1), bv64(0),
    ),
))


def _setup_decomp_len(st: SymState):
    _CTX.clear()
    _CTX["ver"] = st.regs[0]
    _CTX["len"] = st.regs[1]


def _post_decomp_len(_en: SymState, e: SymState):
    v = _CTX["ver"]
    n = _CTX["len"]
    min_len = z3.If(
        v == bv64(1), bv64(V1_PREFIX + V1_FIXED),
        z3.If(
            v == bv64(2), bv64(V2_PREFIX + V2_FIXED),
            z3.If(v == bv64(3), bv64(V3_PREFIX + V3_FIXED), bv64(V4_PREFIX + V4_FIXED)),
        ),
    )
    valid_v = z3.Or(v == bv64(1), v == bv64(2), v == bv64(3), v == bv64(4))
    in_bounds = z3.And(z3.UGE(n, min_len), z3.ULE(n, bv64(MAX_DECOMP_ENV)))
    exp = z3.If(z3.Not(valid_v), MAKO_ERR_INVALID, z3.If(in_bounds, MAKO_OK, MAKO_ERR_BOUNDS))
    return e.regs[0] == exp


register_spec(ProofSpec(
    name="mako_sc_check_decompressed_len",
    setup=_setup_decomp_len,
    postcond=_post_decomp_len,
))

register_spec(ProofSpec(
    name="mako_sc_validate_ssz_withdrawals",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(_CTX["x0"] == bv64(0), MAKO_OK, MAKO_ERR_INVALID),
))


# ---------------------------------------------------------------------------
# 7. mako_sc_validate_ssz_txs_header
# ---------------------------------------------------------------------------
def _setup_txs_header(st: SymState):
    _CTX.clear()
    buf = bv64(0x10000000)
    n = st.regs[1]
    st.regs[0] = buf
    st.regions.append(MemRegion("txs_buf", buf, n, writable=False))
    _CTX["buf"] = buf
    _CTX["len"] = n
    _CTX["off0"] = z3.ZeroExt(32, load_le(st.mem, buf, 4))


def _post_txs_header(_en: SymState, e: SymState):
    n = _CTX["len"]
    off0 = _CTX["off0"]
    cnt = z3.LShR(off0, 2)
    exp = z3.If(
        n == bv64(0), bv64(0),
        z3.If(
            z3.ULT(n, bv64(4)), MAKO_ERR_BOUNDS,
            z3.If(
                z3.Or(off0 == bv64(0), (off0 & bv64(3)) != bv64(0)),
                MAKO_ERR_INVALID,
                z3.If(
                    z3.Or(z3.UGT(off0, n), z3.UGT(cnt, bv64(MAX_TXS_PER_PAYLOAD))),
                    MAKO_ERR_BOUNDS,
                    cnt,
                ),
            ),
        ),
    )
    return e.regs[0] == exp


register_spec(ProofSpec(
    name="mako_sc_validate_ssz_txs_header",
    setup=_setup_txs_header,
    postcond=_post_txs_header,
))


# ---------------------------------------------------------------------------
# 8. mako_sc_parse_ssz_container
# ---------------------------------------------------------------------------
def _setup_parse_container(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    buf = bv64(0x10000000)
    n = st.regs[2]
    ver = st.regs[3]
    st.regs[0] = out
    st.regs[1] = buf
    st.regions.append(MemRegion("view_out", out, bv64(SSZENV_SIZE), writable=True))
    reg_len = z3.If(z3.ULE(n, bv64(MAX_DECOMP_ENV)), n, bv64(0))
    st.regions.append(MemRegion("ssz_buf", buf, reg_len, writable=False))
    _CTX["out"] = out
    _CTX["buf"] = buf
    _CTX["len"] = n
    _CTX["ver"] = ver
    _CTX["extra_off"] = z3.ZeroExt(32, load_le(st.mem, buf + bv64(EXTRA_DATA_OFF), 4))
    _CTX["txs_off"] = z3.ZeroExt(32, load_le(st.mem, buf + bv64(TXS_OFF), 4))
    _CTX["wd_off"] = z3.ZeroExt(32, load_le(st.mem, buf + bv64(WITHDRAWALS_OFF), 4))
    _CTX["tx_hdr_ret"] = z3.BitVec("tx_hdr_ret", 64)


def _call_parse_container(st: SymState, target: str, obls: list):
    if target == "mako_sc_version_fixed_len":
        v = st.regs[0]
        clobber_caller_saved(st, "vfl")
        st.regs[0] = _version_fixed_expr(v)
        return True
    if target == "mako_sc_validate_ssz_txs_header":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        ptr = st.regs[0]
        tlen = st.regs[1]
        obls.append((
            "tx_hdr_args",
            z3.Implies(
                pcond,
                z3.And(
                    ptr == _CTX["buf"] + _CTX["txs_off"],
                    tlen == _CTX["len"] - _CTX["txs_off"],
                ),
            ),
        ))
        clobber_caller_saved(st, "txh")
        st.regs[0] = _CTX["tx_hdr_ret"]
        return True
    return False


def _post_parse_container(_en: SymState, e: SymState):
    out = _CTX["out"]
    n = _CTX["len"]
    ver = _CTX["ver"]
    ex_off = _CTX["extra_off"]
    tx_off = _CTX["txs_off"]
    wd_off = _CTX["wd_off"]
    tx_ret = _CTX["tx_hdr_ret"]

    valid_v = z3.Or(ver == bv64(1), ver == bv64(2), ver == bv64(3), ver == bv64(4))
    fixed = _version_fixed_expr(ver)
    len_ok = z3.And(z3.UGE(n, fixed), z3.ULE(n, bv64(MAX_DECOMP_ENV)))
    ex_len = tx_off - ex_off
    hdr_bounds_ok = z3.And(
        z3.UGE(tx_off, ex_off),
        z3.ULE(tx_off, n),
        z3.ULE(ex_len, bv64(MAX_EXTRA_DATA)),
    )
    wd_bounds_ok = z3.Or(ver == bv64(1), z3.And(z3.UGE(wd_off, tx_off), z3.ULE(wd_off, n)))
    wd_empty_ok = z3.Or(ver == bv64(1), wd_off == n)
    tx_ok = tx_ret >= bv64(0)

    exp_ret = z3.If(
        z3.Not(valid_v), MAKO_ERR_INVALID,
        z3.If(
            z3.Not(len_ok), MAKO_ERR_BOUNDS,
            z3.If(
                ex_off != fixed, MAKO_ERR_INVALID,
                z3.If(
                    z3.Not(hdr_bounds_ok), MAKO_ERR_BOUNDS,
                    z3.If(
                        z3.Not(wd_bounds_ok), MAKO_ERR_BOUNDS,
                        z3.If(
                            z3.Not(wd_empty_ok), MAKO_ERR_INVALID,
                            z3.If(tx_ok, MAKO_OK, tx_ret),
                        ),
                    ),
                ),
            ),
        ),
    )

    all_ok = z3.And(
        valid_v, len_ok, ex_off == fixed, hdr_bounds_ok, wd_bounds_ok, wd_empty_ok, tx_ok,
    )
    fields_ok = z3.And(
        load_le(e.mem, out + bv64(0), 8) == fixed,
        load_le(e.mem, out + bv64(8), 8) == ex_off,
        load_le(e.mem, out + bv64(16), 8) == ex_len,
        load_le(e.mem, out + bv64(24), 8) == tx_off,
        load_le(e.mem, out + bv64(32), 8) == n - tx_off,
        load_le(e.mem, out + bv64(40), 8) == tx_ret,
    )
    return z3.And(e.regs[0] == exp_ret, z3.Implies(all_ok, fields_ok))


register_spec(ProofSpec(
    name="mako_sc_parse_ssz_container",
    setup=_setup_parse_container,
    call_handler=_call_parse_container,
    postcond=_post_parse_container,
))


# ---------------------------------------------------------------------------
# 9. mako_sc_decode_env_beacon_root
# ---------------------------------------------------------------------------
def _setup_decode_beacon(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    buf = bv64(0x10000000)
    n = st.regs[2]
    st.regs[0] = out
    st.regs[1] = buf
    st.regions.append(MemRegion("root_out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("ssz_buf", buf, n, writable=False))
    _CTX["out"] = out
    _CTX["len"] = n
    _CTX["w"] = [load_le(st.mem, buf + bv64(i * 8), 8) for i in range(4)]


def _post_decode_beacon(_en: SymState, e: SymState):
    n = _CTX["len"]
    w = _CTX["w"]
    out = _CTX["out"]
    nz = (w[0] | w[1] | w[2] | w[3]) != bv64(0)
    exp = z3.If(z3.ULT(n, bv64(32)), MAKO_ERR_BOUNDS, z3.If(nz, bv64(1), bv64(0)))
    copied = z3.And(*[load_le(e.mem, out + bv64(i * 8), 8) == w[i] for i in range(4)])
    return z3.And(e.regs[0] == exp, z3.Implies(z3.UGE(n, bv64(32)), copied))


register_spec(ProofSpec(
    name="mako_sc_decode_env_beacon_root",
    setup=_setup_decode_beacon,
    postcond=_post_decode_beacon,
))


# ---------------------------------------------------------------------------
# 10-13. Sidecar initializers & from_flags
# ---------------------------------------------------------------------------
def _setup_sc_empty(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    st.regs[0] = out
    st.regions.append(MemRegion("sc_out", out, bv64(SC_SIZE), writable=True))
    _CTX["out"] = out


register_spec(ProofSpec(
    name="mako_sc_sidecar_init_empty",
    setup=_setup_sc_empty,
    postcond=lambda _en, e: z3.And(
        *[load_le(e.mem, _CTX["out"] + bv64(i * 8), 8) == bv64(0) for i in range(9)]
    ),
))


def _setup_sc_v3(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    broot = bv64(0x10000000)
    st.regs[0] = out
    st.regs[1] = broot
    st.regions.append(MemRegion("sc_out", out, bv64(SC_SIZE), writable=True))
    st.regions.append(MemRegion("broot", broot, bv64(32), writable=False))
    _CTX["out"] = out
    _CTX["bw"] = [load_le(st.mem, broot + bv64(i * 8), 8) for i in range(4)]


register_spec(ProofSpec(
    name="mako_sc_sidecar_init_v3",
    setup=_setup_sc_v3,
    postcond=lambda _en, e: z3.And(
        load_le(e.mem, _CTX["out"] + bv64(SC_KIND), 8) == bv64(SIDECAR_V3),
        *[load_le(e.mem, _CTX["out"] + bv64(SC_BEACON_ROOT + i * 8), 8) == _CTX["bw"][i]
          for i in range(4)],
        *[load_le(e.mem, _CTX["out"] + bv64(SC_REQUESTS_HASH + i * 8), 8) == bv64(0)
          for i in range(4)],
    ),
))


def _setup_sc_v4(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    broot = bv64(0x10000000)
    rhash = bv64(0x10001000)
    st.regs[0] = out
    st.regs[1] = broot
    st.regs[2] = rhash
    st.regions.append(MemRegion("sc_out", out, bv64(SC_SIZE), writable=True))
    st.regions.append(MemRegion("broot", broot, bv64(32), writable=False))
    st.regions.append(MemRegion("rhash", rhash, bv64(32), writable=False))
    _CTX["out"] = out
    _CTX["bw"] = [load_le(st.mem, broot + bv64(i * 8), 8) for i in range(4)]
    _CTX["rw"] = [load_le(st.mem, rhash + bv64(i * 8), 8) for i in range(4)]


register_spec(ProofSpec(
    name="mako_sc_sidecar_init_v4",
    setup=_setup_sc_v4,
    postcond=lambda _en, e: z3.And(
        load_le(e.mem, _CTX["out"] + bv64(SC_KIND), 8) == bv64(SIDECAR_V4),
        *[load_le(e.mem, _CTX["out"] + bv64(SC_BEACON_ROOT + i * 8), 8) == _CTX["bw"][i]
          for i in range(4)],
        *[load_le(e.mem, _CTX["out"] + bv64(SC_REQUESTS_HASH + i * 8), 8) == _CTX["rw"][i]
          for i in range(4)],
    ),
))


def _setup_sc_from_flags(st: SymState):
    _CTX.clear()
    out = bv64(0x20000000)
    broot = bv64(0x10000000)
    rhash = bv64(0x10001000)
    has_b = st.regs[1]
    has_r = st.regs[3]
    st.regs[0] = out
    st.regs[2] = broot
    st.regs[4] = rhash
    st.regions.append(MemRegion("sc_out", out, bv64(SC_SIZE), writable=True))
    st.regions.append(MemRegion("broot", broot, bv64(32), writable=False))
    st.regions.append(MemRegion("rhash", rhash, bv64(32), writable=False))
    _CTX["out"] = out
    _CTX["broot"] = broot
    _CTX["rhash"] = rhash
    _CTX["has_b"] = has_b
    _CTX["has_r"] = has_r


def _call_sc_from_flags(st: SymState, target: str, obls: list):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sc_sidecar_init_empty":
        obls.append(("sff_e", z3.Implies(pcond, st.regs[0] == _CTX["out"])))
        st.mem = store_le(st.mem, _CTX["out"], bv64(SIDECAR_NONE), 8)
        clobber_caller_saved(st, "sff_e")
        return True
    if target == "mako_sc_sidecar_init_v3":
        obls.append(("sff_v3", z3.Implies(
            pcond, z3.And(st.regs[0] == _CTX["out"], st.regs[1] == _CTX["broot"])
        )))
        st.mem = store_le(st.mem, _CTX["out"], bv64(SIDECAR_V3), 8)
        clobber_caller_saved(st, "sff_v3")
        return True
    if target == "mako_sc_sidecar_init_v4":
        obls.append(("sff_v4", z3.Implies(
            pcond,
            z3.And(
                st.regs[0] == _CTX["out"],
                st.regs[1] == _CTX["broot"],
                st.regs[2] == _CTX["rhash"],
            ),
        )))
        st.mem = store_le(st.mem, _CTX["out"], bv64(SIDECAR_V4), 8)
        clobber_caller_saved(st, "sff_v4")
        return True
    return False


def _post_sc_from_flags(_en: SymState, e: SymState):
    hb = _CTX["has_b"] != bv64(0)
    hr = _CTX["has_r"] != bv64(0)
    exp = z3.If(z3.And(hb, hr), bv64(SIDECAR_V4), z3.If(hb, bv64(SIDECAR_V3), bv64(SIDECAR_NONE)))
    return z3.And(e.regs[0] == exp, load_le(e.mem, _CTX["out"], 8) == exp)


register_spec(ProofSpec(
    name="mako_sc_sidecar_from_flags",
    setup=_setup_sc_from_flags,
    call_handler=_call_sc_from_flags,
    postcond=_post_sc_from_flags,
))


# ---------------------------------------------------------------------------
# 14. mako_sc_sidecar_validate_base
# ---------------------------------------------------------------------------
def _setup_sc_validate_base(st: SymState):
    _CTX.clear()
    sc = bv64(0x10000000)
    st.regs[0] = sc
    st.regions.append(MemRegion("sc", sc, bv64(SC_SIZE), writable=False))
    _CTX["sc"] = sc
    _CTX["ver"] = st.regs[1]
    _CTX["blobs"] = st.regs[2]
    _CTX["reqs"] = st.regs[3]
    _CTX["kind"] = load_le(st.mem, sc + bv64(SC_KIND), 8)
    _CTX["req_is_empty"] = z3.BitVec("req_is_empty", 64)
    st.path_conds.append(z3.Or(_CTX["req_is_empty"] == bv64(0), _CTX["req_is_empty"] == bv64(1)))


def _call_sc_validate_base(st: SymState, target: str, obls: list):
    if target == "mako_is_empty_requests_hash":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append((
            "req_hash_ptr",
            z3.Implies(pcond, st.regs[0] == _CTX["sc"] + bv64(SC_REQUESTS_HASH)),
        ))
        clobber_caller_saved(st, "req_hash")
        st.regs[0] = _CTX["req_is_empty"]
        return True
    return False


def _post_sc_validate_base(_en: SymState, e: SymState):
    ver = _CTX["ver"]
    blobs = _CTX["blobs"]
    reqs = _CTX["reqs"]
    kind = _CTX["kind"]
    req_ok = _CTX["req_is_empty"] != bv64(0)
    valid_v = z3.Or(ver == bv64(1), ver == bv64(2), ver == bv64(3), ver == bv64(4))
    exp_kind = z3.If(
        z3.Or(ver == bv64(1), ver == bv64(2)), bv64(SIDECAR_NONE),
        z3.If(ver == bv64(3), bv64(SIDECAR_V3), bv64(SIDECAR_V4)),
    )
    exp = z3.If(
        z3.Not(valid_v), bv64(VALID_BAD_VERSION),
        z3.If(
            blobs != bv64(0), bv64(VALID_NONEMPTY_BLOBS),
            z3.If(
                reqs != bv64(0), bv64(VALID_NONEMPTY_REQS),
                z3.If(
                    kind != exp_kind, bv64(VALID_KIND_MISMATCH),
                    z3.If(
                        z3.And(ver == bv64(4), z3.Not(req_ok)),
                        bv64(VALID_BAD_REQ_HASH), bv64(VALID_OK),
                    ),
                ),
            ),
        ),
    )
    return e.regs[0] == exp


register_spec(ProofSpec(
    name="mako_sc_sidecar_validate_base",
    setup=_setup_sc_validate_base,
    call_handler=_call_sc_validate_base,
    postcond=_post_sc_validate_base,
))


# ---------------------------------------------------------------------------
# 15. mako_sc_payload_ready_matches
# ---------------------------------------------------------------------------
def _setup_payload_ready(st: SymState):
    _CTX.clear()
    ready = bv64(0x10000000)
    parent = bv64(0x20000000)
    st.regs[0] = ready
    st.regs[2] = parent
    st.regions.append(MemRegion("ready", ready, bv64(PREADY_SIZE), writable=False))
    st.regions.append(MemRegion("parent", parent, bv64(32), writable=False))
    _CTX["ready"] = ready
    _CTX["active_id"] = st.regs[1]
    _CTX["parent"] = parent
    _CTX["ready_id"] = load_le(st.mem, ready + bv64(PREADY_ID), 8)
    _CTX["parent_eq"] = z3.BitVec("parent_eq", 64)
    st.path_conds.append(z3.Or(_CTX["parent_eq"] == bv64(0), _CTX["parent_eq"] == bv64(1)))


def _call_payload_ready(st: SymState, target: str, obls: list):
    if target == "mako_b256_eq":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(("b256_args", z3.Implies(
            pcond,
            z3.And(
                st.regs[0] == _CTX["ready"] + bv64(PREADY_PARENT),
                st.regs[1] == _CTX["parent"],
            ),
        )))
        clobber_caller_saved(st, "b256")
        st.regs[0] = _CTX["parent_eq"]
        return True
    return False


register_spec(ProofSpec(
    name="mako_sc_payload_ready_matches",
    setup=_setup_payload_ready,
    call_handler=_call_payload_ready,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        _CTX["ready_id"] == _CTX["active_id"], _CTX["parent_eq"], bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 16-18. Tx type classifiers
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_sc_tx_type_is_base_valid",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        z3.Or(
            _CTX["x0"] == bv64(0),
            _CTX["x0"] == bv64(1),
            _CTX["x0"] == bv64(2),
            _CTX["x0"] == bv64(4),
            _CTX["x0"] == bv64(0x79),
            _CTX["x0"] == bv64(0x7e),
        ),
        bv64(1), bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_sc_tx_type_is_pooled",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        z3.Or(
            _CTX["x0"] == bv64(0),
            _CTX["x0"] == bv64(1),
            _CTX["x0"] == bv64(2),
            _CTX["x0"] == bv64(4),
            _CTX["x0"] == bv64(0x79),
        ),
        bv64(1), bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_sc_tx_type_has_single_ecdsa",
    setup=_setup_u64_1,
    postcond=lambda _en, e: e.regs[0] == z3.If(
        z3.Or(
            _CTX["x0"] == bv64(0),
            _CTX["x0"] == bv64(1),
            _CTX["x0"] == bv64(2),
            _CTX["x0"] == bv64(4),
        ),
        bv64(1), bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 19. mako_sc_check_2718_canonical_prefix
# ---------------------------------------------------------------------------
def _setup_2718_prefix(st: SymState):
    _CTX.clear()
    raw = bv64(0x10000000)
    n = st.regs[1]
    st.regs[0] = raw
    st.regions.append(MemRegion("raw_tx", raw, n, writable=False))
    _CTX["len"] = n
    _CTX["everest"] = st.regs[2]
    _CTX["allow_dep"] = st.regs[3]
    _CTX["b0"] = z3.ZeroExt(56, load_le(st.mem, raw, 1))
    _CTX["b1"] = z3.ZeroExt(56, load_le(st.mem, raw + bv64(1), 1))


def _post_2718_prefix(_en: SymState, e: SymState):
    n = _CTX["len"]
    ev = _CTX["everest"]
    ad = _CTX["allow_dep"]
    b0 = _CTX["b0"]
    b1 = _CTX["b1"]

    std_typed = z3.Or(b0 == bv64(1), b0 == bv64(2), b0 == bv64(4))
    is_base = b0 == bv64(0x79)
    is_dep = b0 == bv64(0x7e)
    typed_ok = z3.If(
        z3.ULT(n, bv64(2)), MAKO_ERR_RLP_SYNTAX,
        z3.If(z3.ULT(b1, bv64(0xc0)), MAKO_ERR_RLP_CANON, b0),
    )

    exp = z3.If(
        n == bv64(0), MAKO_ERR_RLP_SYNTAX,
        z3.If(
            z3.UGE(b0, bv64(0xc0)), bv64(0),
            z3.If(
                std_typed, typed_ok,
                z3.If(
                    is_base, z3.If(ev == bv64(0), MAKO_ERR_INVALID, typed_ok),
                    z3.If(
                        is_dep, z3.If(ad == bv64(0), MAKO_ERR_INVALID, typed_ok),
                        MAKO_ERR_RLP_CANON,
                    ),
                ),
            ),
        ),
    )
    return e.regs[0] == exp


register_spec(ProofSpec(
    name="mako_sc_check_2718_canonical_prefix",
    setup=_setup_2718_prefix,
    postcond=_post_2718_prefix,
))


# ---------------------------------------------------------------------------
# 20. mako_sc_event_id_part
# ---------------------------------------------------------------------------
def _setup_event_id_part(st: SymState):
    _CTX.clear()
    ctx = bv64(0x10000000)
    name = bv64(0x20000000)
    val = bv64(0x30000000)
    st.regs[0] = ctx
    st.regs[1] = name
    st.regs[3] = val
    st.regions.append(MemRegion("sha_ctx", ctx, bv64(112), writable=True))
    st.regions.append(MemRegion("name", name, st.regs[2], writable=False))
    st.regions.append(MemRegion("val", val, st.regs[4], writable=False))
    _CTX["ctx"] = ctx
    _CTX["name"] = name
    _CTX["name_len"] = st.regs[2]
    _CTX["val"] = val
    _CTX["val_len"] = st.regs[4]
    _CTX["call_idx"] = 0


def _call_event_id_part(st: SymState, target: str, obls: list):
    if target != "mako_sha256_update":
        return False
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    idx = _CTX["call_idx"]
    _CTX["call_idx"] = idx + 1
    obls.append((f"sha_ctx_{idx}", z3.Implies(pcond, st.regs[0] == _CTX["ctx"])))
    if idx == 0:
        obls.append((
            "sha_name",
            z3.Implies(
                pcond,
                z3.And(st.regs[1] == _CTX["name"], st.regs[2] == _CTX["name_len"]),
            ),
        ))
    elif idx == 1:
        ptr = st.regs[1]
        check_mem_access(st, ptr, 9, False, obls, "sha_sep_read")
        obls.append((
            "sha_sep",
            z3.Implies(
                pcond,
                z3.And(
                    st.regs[2] == bv64(9),
                    load_le(st.mem, ptr, 1) == bv8(0),
                    load_le(st.mem, ptr + bv64(1), 8) == _CTX["val_len"],
                ),
            ),
        ))
    elif idx == 2:
        obls.append((
            "sha_val",
            z3.Implies(
                pcond,
                z3.And(st.regs[1] == _CTX["val"], st.regs[2] == _CTX["val_len"]),
            ),
        ))
    elif idx == 3:
        ptr = st.regs[1]
        check_mem_access(st, ptr, 1, False, obls, "sha_end_read")
        obls.append((
            "sha_end",
            z3.Implies(
                pcond,
                z3.And(st.regs[2] == bv64(1), load_le(st.mem, ptr, 1) == bv8(0xff)),
            ),
        ))
    else:
        obls.append((f"unexpected_call_{idx}", z3.Implies(pcond, z3.BoolVal(False))))
    clobber_caller_saved(st, f"sha_{idx}")
    return True


register_spec(ProofSpec(
    name="mako_sc_event_id_part",
    setup=_setup_event_id_part,
    call_handler=_call_event_id_part,
    postcond=lambda _en, _e: z3.BoolVal(_CTX["call_idx"] == 4),
))
