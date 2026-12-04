"""Formal verification specs for src/common/consensus/rpc_block.S (24 functions)."""

import z3
from aarch64_sem import check_mem_access
from spec_api import (
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

# Error codes
MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_NOT_FOUND = (1 << 64) - 13

# Tx types
MAKO_TX_LEGACY = 0
MAKO_TX_EIP2930 = 1
MAKO_TX_EIP1559 = 2
MAKO_TX_EIP7702 = 4
MAKO_TX_BASE_AA = 0x79
MAKO_TX_DEPOSIT = 0x7E

# Header layout
HDR_SIZE = 720
HDR_FLAGS = 0
HDR_NUMBER = 8
HDR_GAS_LIMIT = 16
HDR_GAS_USED = 24
HDR_TIMESTAMP = 32
HDR_WITHDRAWALS_ROOT = 336
HDR_BEACON_ROOT = 368
HDR_REQUESTS_HASH = 400
HDR_FLAG_BASE_FEE = 1
HDR_FLAG_WITHDRAWALS = 2
HDR_FLAG_BEACON_ROOT = 16
HDR_FLAG_REQUESTS_HASH = 32

# Sidecar layout
MAKO_SC_MAX_DECOMP_ENV = 10 * 1048576
MAKO_SC_V1_FIXED = 508
MAKO_SC_V2_FIXED = 512
MAKO_SC_V3_FIXED = 528
MAKO_SC_V4_FIXED = 560
MAKO_SC_V1_PREFIX = 65
MAKO_SC_V3_PREFIX = 97
MAKO_SC_SIDECAR_NONE = 0
MAKO_SC_SIDECAR_V3 = 1
MAKO_SC_SIDECAR_V4 = 2
SC_KIND = 0
SC_BEACON_ROOT = 8
SC_REQUESTS_HASH = 40
SC_SIZE = 72

# FeeParams layout
CCFG_FP_DENOM = 0
CCFG_FP_ELAST = 8
CCFG_FP_DENOM_CANYON = 16
CCFG_FP_FLAGS = 24
CCFG_FP_SIZE = 32

# RPCB constants & layouts
MAKO_RPCB_PV_V1 = 1
MAKO_RPCB_PV_V2 = 2
MAKO_RPCB_PV_V3 = 3
MAKO_RPCB_PV_V4 = 4

MAKO_RPCB_FLD_CORE = 1
MAKO_RPCB_FLD_WITHDRAWALS = 2
MAKO_RPCB_FLD_BLOB_GAS = 4
MAKO_RPCB_FLD_EXCESS_BLOB = 8
MAKO_RPCB_FLD_WD_ROOT = 16

MAKO_RPCB_PERR_OK = 0
MAKO_RPCB_PERR_BAD_VERSION = 1
MAKO_RPCB_PERR_NONEMPTY_WD = 2
MAKO_RPCB_PERR_BLOB_TX = 3
MAKO_RPCB_PERR_NONEMPTY_BLOBS = 4
MAKO_RPCB_PERR_NONEMPTY_REQS = 5
MAKO_RPCB_PERR_BAD_REQ_HASH = 6
MAKO_RPCB_PERR_BAD_ENVELOPE = 8

MAKO_RPCB_PATTR_PRE_HOLOCENE = 0
MAKO_RPCB_PATTR_HOLOCENE = 1
MAKO_RPCB_PATTR_JOVIAN = 2

MAKO_RPCB_HM_HAS_TS_MS = 1
MAKO_RPCB_HM_HAS_BASE_FEE = 2
MAKO_RPCB_HM_HAS_WD_ROOT = 4
MAKO_RPCB_HM_HAS_BEACON = 8
MAKO_RPCB_HM_HAS_REQS = 16
RPCB_HM_NUMBER = 0
RPCB_HM_TIMESTAMP = 8
RPCB_HM_TIMESTAMP_MS = 16
RPCB_HM_GAS_LIMIT = 24
RPCB_HM_GAS_USED = 32
RPCB_HM_FLAGS = 40
RPCB_HM_SIZE = 48

MAKO_RPCB_LM_HAS_BLOCK_NUM = 1
MAKO_RPCB_LM_HAS_TX_IDX = 2
MAKO_RPCB_LM_HAS_LOG_IDX = 4
MAKO_RPCB_LM_HAS_TS = 8
MAKO_RPCB_LM_HAS_TS_MS = 16
MAKO_RPCB_LM_REMOVED = 32
RPCB_LM_BLOCK_NUM = 0
RPCB_LM_TX_IDX = 8
RPCB_LM_LOG_IDX = 16
RPCB_LM_BLOCK_TS = 24
RPCB_LM_BLOCK_TS_MS = 32
RPCB_LM_FLAGS = 40
RPCB_LM_SIZE = 48

MAKO_RPCB_TX_HAS_TS = 2
MAKO_RPCB_TX_HAS_TS_MS = 4
MAKO_RPCB_TX_HAS_DEP_NONCE = 8
MAKO_RPCB_TX_HAS_DEP_VER = 16
MAKO_RPCB_TX_HAS_EFF_PRICE = 32
MAKO_RPCB_TX_HAS_FROM = 64
MAKO_RPCB_TX_INNER_GAS_PRICE = 128
MAKO_RPCB_SER_EMIT_FROM = 1
MAKO_RPCB_SER_EMIT_HASH = 2
MAKO_RPCB_SER_EMIT_GAS_PRICE = 4
MAKO_RPCB_SER_EMIT_DEP_NONCE = 8
MAKO_RPCB_SER_EMIT_DEP_VER = 16
MAKO_RPCB_SER_EMIT_TS_MS = 32
RPCB_TX_TYPE = 0
RPCB_TX_BLOCK_TS = 24
RPCB_TX_BLOCK_TS_MS = 32
RPCB_TX_EFF_GAS_PRICE = 40
RPCB_TX_FLAGS = 64
RPCB_TX_SIZE = 104

MAKO_RPCB_GI_COUNT = 15
MAKO_RPCB_GI_FEE_PRESENT = 1
MAKO_RPCB_GI_FEE_HAS_ELAST = 2
MAKO_RPCB_GI_FEE_HAS_DENOM = 4
MAKO_RPCB_GI_FEE_HAS_CANYON = 8
RPCB_GI_PRESENT = 0
RPCB_GI_TIMES = 8
RPCB_GI_FEE_ELAST = 152
RPCB_GI_FEE_DENOM = 156
RPCB_GI_FEE_CANYON = 160
RPCB_GI_FEE_FLAGS = 164
RPCB_GI_SIZE = 168

MAKO_RPCB_ENV_HAS_BEACON = 1
MAKO_RPCB_ENV_HAS_SIG = 2
MAKO_RPCB_ENV_HAS_PHASH = 4
MAKO_RPCB_ENV_IS_V5 = 16
RPCB_ENV_VERSION = 0
RPCB_ENV_FLAGS = 8
RPCB_ENV_SSZ_OFF = 16
RPCB_ENV_SSZ_LEN = 24
RPCB_ENV_BEACON_ROOT = 32
RPCB_ENV_PAYLOAD_HASH = 64
RPCB_ENV_SIG_OFF = 96
RPCB_ENV_REQ_COUNT = 104
RPCB_ENV_BLOB_COUNT = 112
RPCB_ENV_SIZE = 152

# SHA-256("") = EMPTY_REQUESTS_HASH (LE 64-bit words)
_EMPTY_REQ_BYTES = bytes.fromhex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
_EMPTY_REQ_W = [
    int.from_bytes(_EMPTY_REQ_BYTES[i : i + 8], "little") for i in range(0, 32, 8)
]


def _bound(ptr, sz):
    return z3.And(z3.UGE(ptr, bv64(0x100000)), z3.ULE(ptr, bv64(0x70000000 - sz)))


def _disjoint(a, sa, b, sb):
    return z3.Or(z3.ULE(a + bv64(sa), b), z3.ULE(b + bv64(sb), a))


def _udiv_guard(a, b):
    return z3.If(b == bv64(0), bv64(0), z3.UDiv(a, b))


def _is_empty_req_mem(mem, ptr):
    return z3.And(
        *[load_le(mem, ptr + bv64(i * 8), 8) == bv64(_EMPTY_REQ_W[i]) for i in range(4)]
    )


def _sc_fixed_len(ver):
    return z3.If(
        ver == bv64(1),
        bv64(MAKO_SC_V1_FIXED),
        z3.If(
            ver == bv64(2),
            bv64(MAKO_SC_V2_FIXED),
            z3.If(
                ver == bv64(3),
                bv64(MAKO_SC_V3_FIXED),
                z3.If(ver == bv64(4), bv64(MAKO_SC_V4_FIXED), bv64(0)),
            ),
        ),
    )


def _norm_v(v):
    return z3.If(
        z3.ULE(v, bv64(1)),
        v,
        z3.If(
            z3.Or(v == bv64(27), v == bv64(28), z3.UGE(v, bv64(35))),
            (v ^ bv64(1)) & bv64(1),
            bv64(MAKO_ERR_INVALID),
        ),
    )


def _zero_words(mem, ptr, nbytes):
    for off in range(0, nbytes, 8):
        mem = store_le(mem, ptr + bv64(off), bv64(0), 8)
    return mem


def _copy_words(mem, dst, src, nbytes):
    for off in range(0, nbytes, 8):
        mem = store_le(mem, dst + bv64(off), load_le(mem, src + bv64(off), 8), 8)
    return mem


# ---------------------------------------------------------------------------
# 1. mako_rpcb_ts_ms_consistent(ts_sec, ts_ms, has_ts_ms)
# ---------------------------------------------------------------------------
def _tmc_post(e, x):
    sec, ms, has = e.regs[0], e.regs[1], e.regs[2]
    ok = z3.Or(has == bv64(0), _udiv_guard(ms, bv64(1000)) == sec)
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(name="mako_rpcb_ts_ms_consistent", postcond=_tmc_post))


# ---------------------------------------------------------------------------
# 2. mako_rpcb_header_meta_from_hdr(out, hdr, ts_ms, has_ts_ms)
# ---------------------------------------------------------------------------
def _hmf_setup(st):
    out, hdr = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(RPCB_HM_SIZE), writable=True))
    st.regions.append(MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=False))
    st.path_conds.extend(
        [
            _bound(out, RPCB_HM_SIZE),
            _bound(hdr, HDR_SIZE),
            _disjoint(out, RPCB_HM_SIZE, hdr, HDR_SIZE),
        ]
    )


def _hmf_post(e, x):
    out, hdr, ms, has = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ts = load_le(e.mem, hdr + bv64(HDR_TIMESTAMP), 8)
    num = load_le(e.mem, hdr + bv64(HDR_NUMBER), 8)
    glim = load_le(e.mem, hdr + bv64(HDR_GAS_LIMIT), 8)
    gused = load_le(e.mem, hdr + bv64(HDR_GAS_USED), 8)
    hfl = load_le(e.mem, hdr + bv64(HDR_FLAGS), 8)
    ok = z3.Or(has == bv64(0), _udiv_guard(ms, bv64(1000)) == ts)
    exp_ms = z3.If(has != bv64(0), ms, bv64(0))
    exp_fl = (
        z3.If(has != bv64(0), bv64(MAKO_RPCB_HM_HAS_TS_MS), bv64(0))
        | z3.If(
            (hfl & bv64(HDR_FLAG_BASE_FEE)) != bv64(0), bv64(MAKO_RPCB_HM_HAS_BASE_FEE), bv64(0)
        )
        | z3.If(
            (hfl & bv64(HDR_FLAG_WITHDRAWALS)) != bv64(0), bv64(MAKO_RPCB_HM_HAS_WD_ROOT), bv64(0)
        )
        | z3.If(
            (hfl & bv64(HDR_FLAG_BEACON_ROOT)) != bv64(0), bv64(MAKO_RPCB_HM_HAS_BEACON), bv64(0)
        )
        | z3.If(
            (hfl & bv64(HDR_FLAG_REQUESTS_HASH)) != bv64(0), bv64(MAKO_RPCB_HM_HAS_REQS), bv64(0)
        )
    )
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(RPCB_HM_NUMBER), 8) == num,
            load_le(x.mem, out + bv64(RPCB_HM_TIMESTAMP), 8) == ts,
            load_le(x.mem, out + bv64(RPCB_HM_TIMESTAMP_MS), 8) == exp_ms,
            load_le(x.mem, out + bv64(RPCB_HM_GAS_LIMIT), 8) == glim,
            load_le(x.mem, out + bv64(RPCB_HM_GAS_USED), 8) == gused,
            load_le(x.mem, out + bv64(RPCB_HM_FLAGS), 8) == exp_fl,
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(name="mako_rpcb_header_meta_from_hdr", setup=_hmf_setup, postcond=_hmf_post)
)


# ---------------------------------------------------------------------------
# 3. mako_rpcb_log_meta_init(out, blk, txi, logi, ts, ts_ms, flags)
# ---------------------------------------------------------------------------
def _lmi_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(RPCB_LM_SIZE), writable=True))
    st.path_conds.append(_bound(out, RPCB_LM_SIZE))


def _lmi_post(e, x):
    out = e.regs[0]
    blk, txi, logi, ts, ms, fl = e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6]
    has_ms = (fl & bv64(MAKO_RPCB_LM_HAS_TS_MS)) != bv64(0)
    has_ts = (fl & bv64(MAKO_RPCB_LM_HAS_TS)) != bv64(0)
    ok = z3.And(
        (fl & bv64(~0x3F & ((1 << 64) - 1))) == bv64(0),
        z3.Implies(has_ms, z3.And(has_ts, _udiv_guard(ms, bv64(1000)) == ts)),
    )
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(RPCB_LM_BLOCK_NUM), 8)
            == z3.If((fl & bv64(MAKO_RPCB_LM_HAS_BLOCK_NUM)) != bv64(0), blk, bv64(0)),
            load_le(x.mem, out + bv64(RPCB_LM_TX_IDX), 8)
            == z3.If((fl & bv64(MAKO_RPCB_LM_HAS_TX_IDX)) != bv64(0), txi, bv64(0)),
            load_le(x.mem, out + bv64(RPCB_LM_LOG_IDX), 8)
            == z3.If((fl & bv64(MAKO_RPCB_LM_HAS_LOG_IDX)) != bv64(0), logi, bv64(0)),
            load_le(x.mem, out + bv64(RPCB_LM_BLOCK_TS), 8) == z3.If(has_ts, ts, bv64(0)),
            load_le(x.mem, out + bv64(RPCB_LM_BLOCK_TS_MS), 8) == z3.If(has_ms, ms, bv64(0)),
            load_le(x.mem, out + bv64(RPCB_LM_FLAGS), 8) == fl,
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(name="mako_rpcb_log_meta_init", setup=_lmi_setup, postcond=_lmi_post))


# ---------------------------------------------------------------------------
# 4. mako_rpcb_tx_effective_gas_price(tx_type, max_fee, max_prio, base_fee, has_bf)
# ---------------------------------------------------------------------------
def _tegp_post(e, x):
    tt, mf, mp, bf, hbf = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    diff = mf - bf
    tip = z3.If(z3.ULT(mp, diff), mp, diff)
    exp = z3.If(
        tt == bv64(MAKO_TX_DEPOSIT),
        bv64(0),
        z3.If(
            hbf == bv64(0),
            mf,
            z3.If(z3.ULT(mf, bf), bf, bf + tip),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_tx_effective_gas_price", postcond=_tegp_post))


# ---------------------------------------------------------------------------
# 5. mako_rpcb_tx_serde_flags(tx_type, tx_flags)
# ---------------------------------------------------------------------------
def _tsf_post(e, x):
    tt, fl = e.regs[0], e.regs[1]
    is_dep = tt == bv64(MAKO_TX_DEPOSIT)
    exp = (
        z3.If(z3.Not(is_dep), bv64(MAKO_RPCB_SER_EMIT_FROM), bv64(0))
        | z3.If(tt == bv64(MAKO_TX_BASE_AA), bv64(MAKO_RPCB_SER_EMIT_HASH), bv64(0))
        | z3.If(
            z3.And(
                (fl & bv64(MAKO_RPCB_TX_HAS_EFF_PRICE)) != bv64(0),
                (fl & bv64(MAKO_RPCB_TX_INNER_GAS_PRICE)) == bv64(0),
            ),
            bv64(MAKO_RPCB_SER_EMIT_GAS_PRICE),
            bv64(0),
        )
        | z3.If(
            z3.And(is_dep, (fl & bv64(MAKO_RPCB_TX_HAS_DEP_NONCE)) != bv64(0)),
            bv64(MAKO_RPCB_SER_EMIT_DEP_NONCE),
            bv64(0),
        )
        | z3.If(
            z3.And(is_dep, (fl & bv64(MAKO_RPCB_TX_HAS_DEP_VER)) != bv64(0)),
            bv64(MAKO_RPCB_SER_EMIT_DEP_VER),
            bv64(0),
        )
        | z3.If(
            (fl & bv64(MAKO_RPCB_TX_HAS_TS_MS)) != bv64(0), bv64(MAKO_RPCB_SER_EMIT_TS_MS), bv64(0)
        )
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_tx_serde_flags", postcond=_tsf_post))


# ---------------------------------------------------------------------------
# 6. mako_rpcb_tx_validate_serde(meta)
# ---------------------------------------------------------------------------
def _tvs_setup(st):
    m = st.regs[0]
    st.regions.append(MemRegion("meta", m, bv64(RPCB_TX_SIZE), writable=False))
    st.path_conds.append(_bound(m, RPCB_TX_SIZE))


def _tvs_call(st, target, obls):
    if target == "mako_sc_tx_type_is_base_valid":
        t = st.regs[0]
        valid = z3.Or(
            z3.ULE(t, bv64(2)),
            t == bv64(MAKO_TX_EIP7702),
            t == bv64(MAKO_TX_BASE_AA),
            t == bv64(MAKO_TX_DEPOSIT),
        )
        clobber_caller_saved(st, "tvs_valid")
        st.regs[0] = z3.If(valid, bv64(1), bv64(0))
        return True
    return False


def _tvs_post(e, x):
    m = e.regs[0]
    tt = load_le(e.mem, m + bv64(RPCB_TX_TYPE), 8)
    fl = load_le(e.mem, m + bv64(RPCB_TX_FLAGS), 8)
    egp = load_le(e.mem, m + bv64(RPCB_TX_EFF_GAS_PRICE), 8)
    ts = load_le(e.mem, m + bv64(RPCB_TX_BLOCK_TS), 8)
    ms = load_le(e.mem, m + bv64(RPCB_TX_BLOCK_TS_MS), 8)
    valid_tt = z3.Or(
        z3.ULE(tt, bv64(2)),
        tt == bv64(MAKO_TX_EIP7702),
        tt == bv64(MAKO_TX_BASE_AA),
        tt == bv64(MAKO_TX_DEPOSIT),
    )
    dep_or_from = z3.If(
        tt == bv64(MAKO_TX_DEPOSIT),
        egp == bv64(0),
        (fl & bv64(MAKO_RPCB_TX_HAS_FROM)) != bv64(0),
    )
    ts_ok = z3.Implies(
        (fl & bv64(MAKO_RPCB_TX_HAS_TS_MS)) != bv64(0),
        z3.And(
            (fl & bv64(MAKO_RPCB_TX_HAS_TS)) != bv64(0),
            _udiv_guard(ms, bv64(1000)) == ts,
        ),
    )
    ok = z3.And(valid_tt, dep_or_from, ts_ok)
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(
        name="mako_rpcb_tx_validate_serde",
        setup=_tvs_setup,
        call_handler=_tvs_call,
        postcond=_tvs_post,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_rpcb_gen_top_key_idx(key, len)
# ---------------------------------------------------------------------------
_TOP_KEYS = [
    (0, b"bedrockBlock"),
    (1, b"regolithTime"),
    (2, b"canyonTime"),
    (3, b"ecotoneTime"),
    (4, b"fjordTime"),
    (5, b"graniteTime"),
    (6, b"holoceneTime"),
    (7, b"isthmusTime"),
    (8, b"jovianTime"),
]


def _gtk_setup(st):
    k, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("key", k, bv64(16), writable=False))
    st.path_conds.extend([_bound(k, 16), z3.ULE(n, bv64(16))])


def _bytes_match(mem, ptr, b):
    n = len(b)
    conds = []
    if n >= 8:
        conds.append(load_le(mem, ptr, 8) == bv64(int.from_bytes(b[:8], "little")))
        if n == 9:
            conds.append(load_le(mem, ptr + bv64(8), 1) == z3.BitVecVal(b[8], 8))
        elif n == 10:
            v16 = int.from_bytes(b[8:10], "little")
            conds.append(load_le(mem, ptr + bv64(8), 2) == z3.BitVecVal(v16, 16))
        elif n == 11:
            v32 = int.from_bytes(b[7:11], "little")
            conds.append(load_le(mem, ptr + bv64(7), 4) == z3.BitVecVal(v32, 32))
        elif n == 12:
            v32 = int.from_bytes(b[8:12], "little")
            conds.append(load_le(mem, ptr + bv64(8), 4) == z3.BitVecVal(v32, 32))
    return z3.And(*conds)


def _gtk_post(e, x):
    k, n = e.regs[0], e.regs[1]
    exp = bv64(MAKO_ERR_NOT_FOUND)
    for idx, word in reversed(_TOP_KEYS):
        exp = z3.If(z3.And(n == bv64(len(word)), _bytes_match(e.mem, k, word)), bv64(idx), exp)
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_gen_top_key_idx", setup=_gtk_setup, postcond=_gtk_post))


# ---------------------------------------------------------------------------
# 8. mako_rpcb_gen_upgrade_alias_idx(key, len)
# ---------------------------------------------------------------------------
_ALIAS_KEYS = [
    (9, b"v1"),
    (10, b"v2"),
    (11, b"v3"),
    (9, b"azul"),
    (10, b"beryl"),
    (12, b"denim"),
    (11, b"cobalt"),
    (14, b"zenith"),
    (14, b"future"),
    (13, b"everest"),
]


def _gua_setup(st):
    k, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("key", k, bv64(16), writable=False))
    st.path_conds.extend([_bound(k, 16), z3.ULE(n, bv64(16))])


def _short_match(mem, ptr, b):
    n = len(b)
    if n == 2:
        return load_le(mem, ptr, 2) == z3.BitVecVal(int.from_bytes(b, "little"), 16)
    if n == 4:
        return load_le(mem, ptr, 4) == z3.BitVecVal(int.from_bytes(b, "little"), 32)
    if n == 5:
        return z3.And(
            load_le(mem, ptr, 4) == z3.BitVecVal(int.from_bytes(b[:4], "little"), 32),
            load_le(mem, ptr + bv64(4), 1) == z3.BitVecVal(b[4], 8),
        )
    if n == 6:
        return z3.And(
            load_le(mem, ptr, 4) == z3.BitVecVal(int.from_bytes(b[:4], "little"), 32),
            load_le(mem, ptr + bv64(4), 2) == z3.BitVecVal(int.from_bytes(b[4:6], "little"), 16),
        )
    return z3.And(
        load_le(mem, ptr, 4) == z3.BitVecVal(int.from_bytes(b[:4], "little"), 32),
        load_le(mem, ptr + bv64(3), 4) == z3.BitVecVal(int.from_bytes(b[3:7], "little"), 32),
    )


def _gua_post(e, x):
    k, n = e.regs[0], e.regs[1]
    exp = bv64(MAKO_ERR_NOT_FOUND)
    for idx, word in reversed(_ALIAS_KEYS):
        exp = z3.If(z3.And(n == bv64(len(word)), _short_match(e.mem, k, word)), bv64(idx), exp)
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_rpcb_gen_upgrade_alias_idx", setup=_gua_setup, postcond=_gua_post)
)


# ---------------------------------------------------------------------------
# 9. mako_rpcb_gen_info_init(gi)
# ---------------------------------------------------------------------------
def _gii_setup(st):
    gi = st.regs[0]
    st.regions.append(MemRegion("gi", gi, bv64(RPCB_GI_SIZE), writable=True))
    st.path_conds.append(_bound(gi, RPCB_GI_SIZE))


def _gii_call(st, target, obls):
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], RPCB_GI_SIZE, True, obls, "gii_zero")
        st.mem = _zero_words(st.mem, st.regs[0], RPCB_GI_SIZE)
        clobber_caller_saved(st, "gii_zero_c")
        return True
    return False


def _gii_post(e, x):
    gi = e.regs[0]
    return z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, gi + bv64(RPCB_GI_PRESENT), 8) == bv64(0),
        load_le(x.mem, gi + bv64(RPCB_GI_FEE_FLAGS), 4) == z3.BitVecVal(0, 32),
    )


register_spec(
    ProofSpec(
        name="mako_rpcb_gen_info_init",
        setup=_gii_setup,
        call_handler=_gii_call,
        postcond=_gii_post,
    )
)


# ---------------------------------------------------------------------------
# 10. mako_rpcb_gen_info_set_time(gi, idx, val)
# ---------------------------------------------------------------------------
def _gst_setup(st):
    gi = st.regs[0]
    st.regions.append(MemRegion("gi", gi, bv64(RPCB_GI_SIZE), writable=True))
    st.path_conds.append(_bound(gi, RPCB_GI_SIZE))


def _gst_post(e, x):
    gi, idx, val = e.regs[0], e.regs[1], e.regs[2]
    old_p = load_le(e.mem, gi + bv64(RPCB_GI_PRESENT), 8)
    ok = z3.ULT(idx, bv64(MAKO_RPCB_GI_COUNT))
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, gi + bv64(RPCB_GI_TIMES) + (idx << 3), 8) == val,
            load_le(x.mem, gi + bv64(RPCB_GI_PRESENT), 8) == (old_p | (bv64(1) << idx)),
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(name="mako_rpcb_gen_info_set_time", setup=_gst_setup, postcond=_gst_post))


# ---------------------------------------------------------------------------
# 11. mako_rpcb_gen_info_set_fee(gi, elast, denom, canyon, flags)
# ---------------------------------------------------------------------------
def _gsf_setup(st):
    gi = st.regs[0]
    st.regions.append(MemRegion("gi", gi, bv64(RPCB_GI_SIZE), writable=True))
    st.path_conds.append(_bound(gi, RPCB_GI_SIZE))


def _gsf_post(e, x):
    gi, el, dn, cy, fl = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    ok = z3.And(
        (fl & bv64(~0x0F & ((1 << 64) - 1))) == bv64(0),
        z3.LShR(el, 32) == bv64(0),
        z3.LShR(dn, 32) == bv64(0),
        z3.LShR(cy, 32) == bv64(0),
    )
    e_el = z3.If((fl & bv64(MAKO_RPCB_GI_FEE_HAS_ELAST)) != bv64(0), el, bv64(0))
    e_dn = z3.If((fl & bv64(MAKO_RPCB_GI_FEE_HAS_DENOM)) != bv64(0), dn, bv64(0))
    e_cy = z3.If((fl & bv64(MAKO_RPCB_GI_FEE_HAS_CANYON)) != bv64(0), cy, bv64(0))
    e_fl = fl | bv64(MAKO_RPCB_GI_FEE_PRESENT)
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, gi + bv64(RPCB_GI_FEE_ELAST), 4) == z3.Extract(31, 0, e_el),
            load_le(x.mem, gi + bv64(RPCB_GI_FEE_DENOM), 4) == z3.Extract(31, 0, e_dn),
            load_le(x.mem, gi + bv64(RPCB_GI_FEE_CANYON), 4) == z3.Extract(31, 0, e_cy),
            load_le(x.mem, gi + bv64(RPCB_GI_FEE_FLAGS), 4) == z3.Extract(31, 0, e_fl),
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(name="mako_rpcb_gen_info_set_fee", setup=_gsf_setup, postcond=_gsf_post))


# ---------------------------------------------------------------------------
# 12. mako_rpcb_gen_info_to_fee_params(out, gi)
# ---------------------------------------------------------------------------
def _gtf_setup(st):
    out, gi = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(CCFG_FP_SIZE), writable=True))
    st.regions.append(MemRegion("gi", gi, bv64(RPCB_GI_SIZE), writable=False))
    st.path_conds.extend(
        [
            _bound(out, CCFG_FP_SIZE),
            _bound(gi, RPCB_GI_SIZE),
            _disjoint(out, CCFG_FP_SIZE, gi, RPCB_GI_SIZE),
        ]
    )


def _gtf_post(e, x):
    out, gi = e.regs[0], e.regs[1]
    fl = z3.ZeroExt(32, load_le(e.mem, gi + bv64(RPCB_GI_FEE_FLAGS), 4))
    el = z3.ZeroExt(32, load_le(e.mem, gi + bv64(RPCB_GI_FEE_ELAST), 4))
    dn = z3.ZeroExt(32, load_le(e.mem, gi + bv64(RPCB_GI_FEE_DENOM), 4))
    cy = z3.ZeroExt(32, load_le(e.mem, gi + bv64(RPCB_GI_FEE_CANYON), 4))
    present = (fl & bv64(MAKO_RPCB_GI_FEE_PRESENT)) != bv64(0)
    return z3.If(
        present,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(CCFG_FP_DENOM), 8) == dn,
            load_le(x.mem, out + bv64(CCFG_FP_ELAST), 8) == el,
            load_le(x.mem, out + bv64(CCFG_FP_DENOM_CANYON), 8) == cy,
            load_le(x.mem, out + bv64(CCFG_FP_FLAGS), 8) == (z3.LShR(fl, 1) & bv64(7)),
        ),
        x.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
    )


register_spec(
    ProofSpec(name="mako_rpcb_gen_info_to_fee_params", setup=_gtf_setup, postcond=_gtf_post)
)


# ---------------------------------------------------------------------------
# 13. mako_rpcb_classify_payload_fields(field_mask)
# ---------------------------------------------------------------------------
def _cpf_post(e, x):
    m = e.regs[0]
    m2 = MAKO_RPCB_FLD_CORE | MAKO_RPCB_FLD_WITHDRAWALS
    m3 = m2 | MAKO_RPCB_FLD_BLOB_GAS | MAKO_RPCB_FLD_EXCESS_BLOB
    m4 = m3 | MAKO_RPCB_FLD_WD_ROOT
    exp = z3.If(
        m == bv64(m2),
        bv64(MAKO_RPCB_PV_V2),
        z3.If(
            m == bv64(m3),
            bv64(MAKO_RPCB_PV_V3),
            z3.If(m == bv64(m4), bv64(MAKO_RPCB_PV_V4), bv64(MAKO_ERR_INVALID)),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_classify_payload_fields", postcond=_cpf_post))


# ---------------------------------------------------------------------------
# 14. mako_rpcb_payload_ver_from_hdr(hdr_flags)
# ---------------------------------------------------------------------------
def _pvh_post(e, x):
    fl = e.regs[0]
    has_wd = (fl & bv64(HDR_FLAG_WITHDRAWALS)) != bv64(0)
    has_bc = (fl & bv64(HDR_FLAG_BEACON_ROOT)) != bv64(0)
    has_rq = (fl & bv64(HDR_FLAG_REQUESTS_HASH)) != bv64(0)
    exp = z3.If(
        z3.Not(has_wd),
        bv64(MAKO_RPCB_PV_V1),
        z3.If(
            z3.Not(has_bc),
            bv64(MAKO_RPCB_PV_V2),
            z3.If(has_rq, bv64(MAKO_RPCB_PV_V4), bv64(MAKO_RPCB_PV_V3)),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_payload_ver_from_hdr", postcond=_pvh_post))


# ---------------------------------------------------------------------------
# 15. mako_rpcb_validate_payload_with_sidecar(ver, wd_cnt, has_btx, sc, bh_cnt)
# ---------------------------------------------------------------------------
def _vps_setup(st):
    sc = st.regs[3]
    st.regions.append(MemRegion("sc", sc, bv64(SC_SIZE), writable=False))
    st.path_conds.append(_bound(sc, SC_SIZE))


def _vps_call(st, target, obls):
    if target == "mako_is_empty_requests_hash":
        check_mem_access(st, st.regs[0], 32, False, obls, "vps_reqh")
        is_emp = _is_empty_req_mem(st.mem, st.regs[0])
        clobber_caller_saved(st, "vps_reqh_c")
        st.regs[0] = z3.If(is_emp, bv64(1), bv64(0))
        return True
    return False


def _vps_post(e, x):
    ver, wd, btx, sc, bh = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    kind = load_le(e.mem, sc + bv64(SC_KIND), 8)
    emp_req = _is_empty_req_mem(e.mem, sc + bv64(SC_REQUESTS_HASH))
    exp = z3.If(
        z3.Or(z3.ULT(ver, bv64(1)), z3.UGT(ver, bv64(4))),
        bv64(MAKO_RPCB_PERR_BAD_VERSION),
        z3.If(
            z3.And(z3.UGE(ver, bv64(2)), wd != bv64(0)),
            bv64(MAKO_RPCB_PERR_NONEMPTY_WD),
            z3.If(
                z3.And(z3.UGE(ver, bv64(3)), btx != bv64(0)),
                bv64(MAKO_RPCB_PERR_BLOB_TX),
                z3.If(
                    z3.UGT(kind, bv64(MAKO_SC_SIDECAR_V4)),
                    bv64(MAKO_RPCB_PERR_BAD_VERSION),
                    z3.If(
                        kind == bv64(MAKO_SC_SIDECAR_NONE),
                        bv64(MAKO_RPCB_PERR_OK),
                        z3.If(
                            bh != bv64(0),
                            bv64(MAKO_RPCB_PERR_NONEMPTY_BLOBS),
                            z3.If(
                                z3.And(kind == bv64(MAKO_SC_SIDECAR_V4), z3.Not(emp_req)),
                                bv64(MAKO_RPCB_PERR_BAD_REQ_HASH),
                                bv64(MAKO_RPCB_PERR_OK),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_rpcb_validate_payload_with_sidecar",
        setup=_vps_setup,
        call_handler=_vps_call,
        postcond=_vps_post,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_rpcb_payload_ssz_env_len(version, payload_ssz_len)
# ---------------------------------------------------------------------------
def _sel_call(st, target, obls):
    if target == "mako_sc_version_fixed_len":
        v = st.regs[0]
        clobber_caller_saved(st, "sel_fl")
        st.regs[0] = _sc_fixed_len(v)
        return True
    return False


def _sel_post(e, x):
    ver, plen = e.regs[0], e.regs[1]
    fl = _sc_fixed_len(ver)
    exp = z3.If(
        z3.Or(z3.ULT(ver, bv64(1)), z3.UGT(ver, bv64(4))),
        bv64(MAKO_ERR_INVALID),
        z3.If(
            z3.Or(z3.UGT(plen, bv64(MAKO_SC_MAX_DECOMP_ENV)), z3.ULT(plen, fl)),
            bv64(MAKO_ERR_BOUNDS),
            z3.If(z3.ULE(ver, bv64(2)), plen, plen + bv64(32)),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_rpcb_payload_ssz_env_len",
        call_handler=_sel_call,
        postcond=_sel_post,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_rpcb_payload_env_decode_ssz(out, buf, len)
# ---------------------------------------------------------------------------
_PED_CTX = {}
_PED_H = [z3.BitVec(f"rpcb_ped_h{i}", 64) for i in range(4)]


def _ped_setup(st):
    _PED_CTX.clear()
    out, buf, n = st.regs[0], st.regs[1], st.regs[2]
    _PED_CTX["buf"] = buf
    _PED_CTX["len"] = n
    cap = MAKO_SC_MAX_DECOMP_ENV
    st.regions.append(MemRegion("out", out, bv64(RPCB_ENV_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, bv64(cap), writable=False))
    st.path_conds.extend(
        [_bound(out, RPCB_ENV_SIZE), _bound(buf, cap), _disjoint(out, RPCB_ENV_SIZE, buf, cap)]
    )


def _ped_call(st, target, obls):
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], RPCB_ENV_SIZE, True, obls, "ped_zero")
        st.mem = _zero_words(st.mem, st.regs[0], RPCB_ENV_SIZE)
        clobber_caller_saved(st, "ped_zero_c")
        return True
    if target == "mako_payload_hash_from_ssz":
        out32, p, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out32, 32, True, obls, "ped_ph_out")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(
            (
                "ped_ph_slice",
                z3.Implies(pcond, z3.And(p == _PED_CTX["buf"], n == _PED_CTX["len"])),
            )
        )
        for i in range(4):
            st.mem = store_le(st.mem, out32 + bv64(i * 8), _PED_H[i], 8)
        clobber_caller_saved(st, "ped_ph_c")
        return True
    return False


def _ped_post(e, x):
    out, buf, n = e.regs[0], e.regs[1], e.regs[2]
    ok = z3.And(z3.UGE(n, bv64(32)), z3.ULE(n, bv64(MAKO_SC_MAX_DECOMP_ENV)))
    w = [load_le(e.mem, buf + bv64(i * 8), 8) for i in range(4)]
    nonzero = (w[0] | w[1] | w[2] | w[3]) != bv64(0)
    exp_fl = z3.If(
        nonzero,
        bv64(MAKO_RPCB_ENV_HAS_PHASH | MAKO_RPCB_ENV_HAS_BEACON),
        bv64(MAKO_RPCB_ENV_HAS_PHASH),
    )
    bc_ok = z3.And(
        *[
            load_le(x.mem, out + bv64(RPCB_ENV_BEACON_ROOT + i * 8), 8)
            == z3.If(nonzero, w[i], bv64(0))
            for i in range(4)
        ]
    )
    ph_ok = z3.And(
        *[
            load_le(x.mem, out + bv64(RPCB_ENV_PAYLOAD_HASH + i * 8), 8) == _PED_H[i]
            for i in range(4)
        ]
    )
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(RPCB_ENV_FLAGS), 8) == exp_fl,
            load_le(x.mem, out + bv64(RPCB_ENV_SSZ_OFF), 8) == bv64(32),
            load_le(x.mem, out + bv64(RPCB_ENV_SSZ_LEN), 8) == n - bv64(32),
            bc_ok,
            ph_ok,
        ),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
    )


register_spec(
    ProofSpec(
        name="mako_rpcb_payload_env_decode_ssz",
        setup=_ped_setup,
        call_handler=_ped_call,
        postcond=_ped_post,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_rpcb_net_env_decode(out, version, decomp_buf, decomp_len)
# ---------------------------------------------------------------------------
_NED_CTX = {}
_NED_H = [z3.BitVec(f"rpcb_ned_h{i}", 64) for i in range(4)]


def _ned_setup(st):
    _NED_CTX.clear()
    out, buf, n = st.regs[0], st.regs[2], st.regs[3]
    _NED_CTX["buf"] = buf
    _NED_CTX["len"] = n
    cap = MAKO_SC_MAX_DECOMP_ENV
    st.regions.append(MemRegion("out", out, bv64(RPCB_ENV_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, bv64(cap), writable=False))
    st.path_conds.extend(
        [_bound(out, RPCB_ENV_SIZE), _bound(buf, cap), _disjoint(out, RPCB_ENV_SIZE, buf, cap)]
    )


def _ned_call(st, target, obls):
    if target == "mako_sc_version_fixed_len":
        v = st.regs[0]
        clobber_caller_saved(st, "ned_fl")
        st.regs[0] = _sc_fixed_len(v)
        return True
    if target == "mako_sig_normalize_v":
        v = st.regs[0]
        clobber_caller_saved(st, "ned_nv")
        st.regs[0] = _norm_v(v)
        return True
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], RPCB_ENV_SIZE, True, obls, "ned_zero")
        st.mem = _zero_words(st.mem, st.regs[0], RPCB_ENV_SIZE)
        clobber_caller_saved(st, "ned_zero_c")
        return True
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 32, True, obls, "ned_cp_dst")
        check_mem_access(st, st.regs[1], 32, False, obls, "ned_cp_src")
        st.mem = _copy_words(st.mem, st.regs[0], st.regs[1], 32)
        clobber_caller_saved(st, "ned_cp_c")
        return True
    if target == "mako_payload_hash_from_ssz":
        out32, p, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out32, 32, True, obls, "ned_ph_out")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append(
            (
                "ned_ph_slice",
                z3.Implies(
                    pcond,
                    z3.And(p == _NED_CTX["buf"] + bv64(65), n == _NED_CTX["len"] - bv64(65)),
                ),
            )
        )
        for i in range(4):
            st.mem = store_le(st.mem, out32 + bv64(i * 8), _NED_H[i], 8)
        clobber_caller_saved(st, "ned_ph_c")
        return True
    return False


def _ned_post(e, x):
    out, ver, buf, n = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bad_ver = z3.Or(z3.ULT(ver, bv64(1)), z3.UGT(ver, bv64(4)))
    pfx = z3.If(z3.ULE(ver, bv64(2)), bv64(MAKO_SC_V1_PREFIX), bv64(MAKO_SC_V3_PREFIX))
    min_len = pfx + _sc_fixed_len(ver)
    bad_bnd = z3.Or(z3.UGT(n, bv64(MAKO_SC_MAX_DECOMP_ENV)), z3.ULT(n, min_len))
    vbyte = z3.ZeroExt(56, load_le(e.mem, buf + bv64(64), 1))
    bad_v = _norm_v(vbyte) == bv64(MAKO_ERR_INVALID)
    exp_fl = z3.If(
        z3.ULE(ver, bv64(2)),
        bv64(MAKO_RPCB_ENV_HAS_SIG | MAKO_RPCB_ENV_HAS_PHASH),
        bv64(MAKO_RPCB_ENV_HAS_BEACON | MAKO_RPCB_ENV_HAS_SIG | MAKO_RPCB_ENV_HAS_PHASH),
    )
    bc_ok = z3.And(
        *[
            load_le(x.mem, out + bv64(RPCB_ENV_BEACON_ROOT + i * 8), 8)
            == z3.If(
                z3.ULE(ver, bv64(2)),
                bv64(0),
                load_le(e.mem, buf + bv64(65 + i * 8), 8),
            )
            for i in range(4)
        ]
    )
    ph_ok = z3.And(
        *[
            load_le(x.mem, out + bv64(RPCB_ENV_PAYLOAD_HASH + i * 8), 8) == _NED_H[i]
            for i in range(4)
        ]
    )
    return z3.If(
        bad_ver,
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            bad_bnd,
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.If(
                bad_v,
                x.regs[0] == bv64(MAKO_ERR_INVALID),
                z3.And(
                    x.regs[0] == bv64(MAKO_OK),
                    load_le(x.mem, out + bv64(RPCB_ENV_VERSION), 8) == ver,
                    load_le(x.mem, out + bv64(RPCB_ENV_FLAGS), 8) == exp_fl,
                    load_le(x.mem, out + bv64(RPCB_ENV_SSZ_OFF), 8) == pfx,
                    load_le(x.mem, out + bv64(RPCB_ENV_SSZ_LEN), 8) == n - pfx,
                    load_le(x.mem, out + bv64(RPCB_ENV_SIG_OFF), 8) == bv64(0),
                    bc_ok,
                    ph_ok,
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_rpcb_net_env_decode",
        setup=_ned_setup,
        call_handler=_ned_call,
        postcond=_ned_post,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_rpcb_net_env_encode_hdr(out, cap, version, sig65, beacon, has_beacon)
# ---------------------------------------------------------------------------
def _neh_setup(st):
    out, sig, bc = st.regs[0], st.regs[3], st.regs[4]
    st.regions.append(MemRegion("out", out, bv64(128), writable=True))
    st.regions.append(MemRegion("sig", sig, bv64(65), writable=False))
    st.regions.append(MemRegion("bc", bc, bv64(32), writable=False))
    st.path_conds.extend(
        [
            _bound(out, 128),
            _bound(sig, 65),
            _bound(bc, 32),
            _disjoint(out, 128, sig, 65),
            _disjoint(out, 128, bc, 32),
        ]
    )


def _neh_call(st, target, obls):
    if target == "mako_sig_normalize_v":
        v = st.regs[0]
        clobber_caller_saved(st, "neh_nv")
        st.regs[0] = _norm_v(v)
        return True
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        n_val = n.as_long() if z3.is_bv_value(n) else 32
        check_mem_access(st, dst, n_val, True, obls, f"neh_cp_d_{n_val}")
        check_mem_access(st, src, n_val, False, obls, f"neh_cp_s_{n_val}")
        st.mem = _copy_words(st.mem, dst, src, n_val)
        clobber_caller_saved(st, f"neh_cp_c_{n_val}")
        return True
    return False


def _neh_post(e, x):
    out, cap, ver, sig, bc, hbc = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
    )
    bad_ver = z3.Or(
        z3.ULT(ver, bv64(1)),
        z3.UGT(ver, bv64(4)),
        z3.And(z3.UGT(ver, bv64(2)), hbc == bv64(0)),
    )
    need = z3.If(z3.ULE(ver, bv64(2)), bv64(MAKO_SC_V1_PREFIX), bv64(MAKO_SC_V3_PREFIX))
    bad_cap = z3.ULT(cap, need)
    vbyte = z3.ZeroExt(56, load_le(e.mem, sig + bv64(64), 1))
    nv = _norm_v(vbyte)
    sig_ok = z3.And(
        *[
            load_le(x.mem, out + bv64(i * 8), 8) == load_le(e.mem, sig + bv64(i * 8), 8)
            for i in range(8)
        ]
    )
    bc_ok = z3.Implies(
        z3.UGT(ver, bv64(2)),
        z3.And(
            *[
                load_le(x.mem, out + bv64(65 + i * 8), 8) == load_le(e.mem, bc + bv64(i * 8), 8)
                for i in range(4)
            ]
        ),
    )
    return z3.If(
        bad_ver,
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            bad_cap,
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.If(
                nv == bv64(MAKO_ERR_INVALID),
                x.regs[0] == bv64(MAKO_ERR_INVALID),
                z3.And(
                    x.regs[0] == need,
                    sig_ok,
                    load_le(x.mem, out + bv64(64), 1) == z3.Extract(7, 0, nv),
                    bc_ok,
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_rpcb_net_env_encode_hdr",
        setup=_neh_setup,
        call_handler=_neh_call,
        postcond=_neh_post,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_rpcb_env_v5_validate(env)
# ---------------------------------------------------------------------------
def _ev5_setup(st):
    env = st.regs[0]
    st.regions.append(MemRegion("env", env, bv64(RPCB_ENV_SIZE), writable=False))
    st.path_conds.append(_bound(env, RPCB_ENV_SIZE))


def _ev5_post(e, x):
    env = e.regs[0]
    ver = load_le(e.mem, env + bv64(RPCB_ENV_VERSION), 8)
    fl = load_le(e.mem, env + bv64(RPCB_ENV_FLAGS), 8)
    bc = load_le(e.mem, env + bv64(RPCB_ENV_BLOB_COUNT), 8)
    rc = load_le(e.mem, env + bv64(RPCB_ENV_REQ_COUNT), 8)
    exp = z3.If(
        ver != bv64(MAKO_RPCB_PV_V4),
        bv64(MAKO_RPCB_PERR_BAD_VERSION),
        z3.If(
            (fl & bv64(MAKO_RPCB_ENV_IS_V5)) == bv64(0),
            bv64(MAKO_RPCB_PERR_BAD_ENVELOPE),
            z3.If(
                bc != bv64(0),
                bv64(MAKO_RPCB_PERR_NONEMPTY_BLOBS),
                z3.If(
                    rc != bv64(0),
                    bv64(MAKO_RPCB_PERR_NONEMPTY_REQS),
                    bv64(MAKO_RPCB_PERR_OK),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_env_v5_validate", setup=_ev5_setup, postcond=_ev5_post))


# ---------------------------------------------------------------------------
# 21. mako_rpcb_hdr_base_fee_sat_u64(u256_ptr)
# ---------------------------------------------------------------------------
def _bfs_setup(st):
    p = st.regs[0]
    st.regions.append(MemRegion("bf", p, bv64(32), writable=False))
    st.path_conds.append(_bound(p, 32))


def _bfs_post(e, x):
    p = e.regs[0]
    l0 = load_le(e.mem, p, 8)
    l1 = load_le(e.mem, p + bv64(8), 8)
    l2 = load_le(e.mem, p + bv64(16), 8)
    l3 = load_le(e.mem, p + bv64(24), 8)
    hi = (l1 | l2) | l3
    return x.regs[0] == z3.If(hi == bv64(0), l0, bv64((1 << 64) - 1))


register_spec(
    ProofSpec(name="mako_rpcb_hdr_base_fee_sat_u64", setup=_bfs_setup, postcond=_bfs_post)
)


# ---------------------------------------------------------------------------
# 22. mako_rpcb_payload_apply_sidecar_hdr(hdr, sc)
# ---------------------------------------------------------------------------
def _pash_setup(st):
    hdr, sc = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=True))
    st.regions.append(MemRegion("sc", sc, bv64(SC_SIZE), writable=False))
    st.path_conds.extend(
        [_bound(hdr, HDR_SIZE), _bound(sc, SC_SIZE), _disjoint(hdr, HDR_SIZE, sc, SC_SIZE)]
    )


def _pash_call(st, target, obls):
    if target == "mako_is_empty_requests_hash":
        check_mem_access(st, st.regs[0], 32, False, obls, "pash_reqh")
        is_emp = _is_empty_req_mem(st.mem, st.regs[0])
        clobber_caller_saved(st, "pash_reqh_c")
        st.regs[0] = z3.If(is_emp, bv64(1), bv64(0))
        return True
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 32, True, obls, "pash_cp_d")
        check_mem_access(st, st.regs[1], 32, False, obls, "pash_cp_s")
        st.mem = _copy_words(st.mem, st.regs[0], st.regs[1], 32)
        clobber_caller_saved(st, "pash_cp_c")
        return True
    return False


def _pash_post(e, x):
    hdr, sc = e.regs[0], e.regs[1]
    kind = load_le(e.mem, sc + bv64(SC_KIND), 8)
    old_fl = load_le(e.mem, hdr + bv64(HDR_FLAGS), 8)
    emp_req = _is_empty_req_mem(e.mem, sc + bv64(SC_REQUESTS_HASH))
    bc_eq = z3.And(
        *[
            load_le(x.mem, hdr + bv64(HDR_BEACON_ROOT + i * 8), 8)
            == load_le(e.mem, sc + bv64(SC_BEACON_ROOT + i * 8), 8)
            for i in range(4)
        ]
    )
    rq_eq = z3.And(
        *[
            load_le(x.mem, hdr + bv64(HDR_REQUESTS_HASH + i * 8), 8)
            == load_le(e.mem, sc + bv64(SC_REQUESTS_HASH + i * 8), 8)
            for i in range(4)
        ]
    )
    mask_both = bv64(~(HDR_FLAG_BEACON_ROOT | HDR_FLAG_REQUESTS_HASH) & ((1 << 64) - 1))
    mask_rq = bv64(~HDR_FLAG_REQUESTS_HASH & ((1 << 64) - 1))
    return z3.If(
        z3.UGT(kind, bv64(MAKO_SC_SIDECAR_V4)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            kind == bv64(MAKO_SC_SIDECAR_NONE),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, hdr + bv64(HDR_FLAGS), 8) == (old_fl & mask_both),
            ),
            z3.If(
                kind == bv64(MAKO_SC_SIDECAR_V3),
                z3.And(
                    x.regs[0] == bv64(MAKO_OK),
                    bc_eq,
                    load_le(x.mem, hdr + bv64(HDR_FLAGS), 8)
                    == ((old_fl | bv64(HDR_FLAG_BEACON_ROOT)) & mask_rq),
                ),
                z3.If(
                    emp_req,
                    z3.And(
                        x.regs[0] == bv64(MAKO_OK),
                        bc_eq,
                        rq_eq,
                        load_le(x.mem, hdr + bv64(HDR_FLAGS), 8)
                        == (old_fl | bv64(HDR_FLAG_BEACON_ROOT | HDR_FLAG_REQUESTS_HASH)),
                    ),
                    x.regs[0] == bv64(MAKO_ERR_INVALID),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_rpcb_payload_apply_sidecar_hdr",
        setup=_pash_setup,
        call_handler=_pash_call,
        postcond=_pash_post,
    )
)


# ---------------------------------------------------------------------------
# 23. mako_rpcb_payload_v4_set_wd_root(hdr, wd_root)
# ---------------------------------------------------------------------------
def _v4wd_setup(st):
    hdr, wd = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("hdr", hdr, bv64(HDR_SIZE), writable=True))
    st.regions.append(MemRegion("wd", wd, bv64(32), writable=False))
    st.path_conds.extend(
        [_bound(hdr, HDR_SIZE), _bound(wd, 32), _disjoint(hdr, HDR_SIZE, wd, 32)]
    )


def _v4wd_post(e, x):
    hdr, wd = e.regs[0], e.regs[1]
    old_fl = load_le(e.mem, hdr + bv64(HDR_FLAGS), 8)
    wd_eq = z3.And(
        *[
            load_le(x.mem, hdr + bv64(HDR_WITHDRAWALS_ROOT + i * 8), 8)
            == load_le(e.mem, wd + bv64(i * 8), 8)
            for i in range(4)
        ]
    )
    return z3.And(
        x.regs[0] == bv64(MAKO_OK),
        wd_eq,
        load_le(x.mem, hdr + bv64(HDR_FLAGS), 8) == (old_fl | bv64(HDR_FLAG_WITHDRAWALS)),
    )


register_spec(
    ProofSpec(name="mako_rpcb_payload_v4_set_wd_root", setup=_v4wd_setup, postcond=_v4wd_post)
)


# ---------------------------------------------------------------------------
# 24. mako_rpcb_pattr_extra_mode(has_eip1559_params, has_min_base_fee)
# ---------------------------------------------------------------------------
def _pem_post(e, x):
    h1559, hmin = e.regs[0], e.regs[1]
    exp = z3.If(
        h1559 == bv64(0),
        z3.If(hmin != bv64(0), bv64(MAKO_ERR_INVALID), bv64(MAKO_RPCB_PATTR_PRE_HOLOCENE)),
        z3.If(hmin == bv64(0), bv64(MAKO_RPCB_PATTR_HOLOCENE), bv64(MAKO_RPCB_PATTR_JOVIAN)),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_rpcb_pattr_extra_mode", postcond=_pem_post))
