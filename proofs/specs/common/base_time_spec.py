"""Formal verification specs for src/common/consensus/base_time.S.

Proves all 11 BaseTime 200 ms metadata deposit & Denim timestamp schedule
functions: exact saturating multiply, 200ms slot validity predicate, storage
slot decode, 36B ABI calldata encode/decode bijection, overflow-checked
timestamp_ms, full BaseTime deposit validation (composing predeploy/depositor/
source_hash_base_time/decode_calldata), overflow-free div_ceil activation block,
subsecond activation check, saturating millisecond schedule, and (sec, ms) split.
"""

from __future__ import annotations

import z3

from spec_api import (
    MemRegion,
    ProofSpec,
    bv64,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2
MAKO_TX_DEPOSIT = 0x7E
MAKO_PREDEPLOY_BASE_TIME = 24
MAKO_REGOLITH_SYSTEM_TX_GAS = 1_000_000

TX_SIZE = 384
TX_TYPE = 0
TX_FLAGS = 8
TX_GAS_LIMIT = 32
TX_MINT_LO = 72
TX_TO = 88
TX_FROM = 112
TX_SOURCE_HASH = 136
TX_VALUE = 168
TX_INPUT = 264

DENIM_SCHED_SIZE = 32
DENIM_SCHED_GENESIS_NUM = 0
DENIM_SCHED_GENESIS_TS = 8
DENIM_SCHED_LEGACY_INTERVAL = 16
DENIM_SCHED_ACTIVATION_TS = 24

U64_MAX = (1 << 64) - 1
SELECTOR_LE = 0x94F3BD86

# Uninterpreted compositional contracts for cross-function calls.
UF_SAT_MUL = z3.Function("mako_sat_mul_u64_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                         z3.BitVecSort(64))
UF_ACT_BLK = z3.Function("mako_denim_act_blk_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                         z3.BitVecSort(64), z3.BitVecSort(64))
UF_TS_MS = z3.Function("mako_denim_ts_ms_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                       z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
                       z3.BitVecSort(64))
UF_IS_DEP = z3.Function("mako_is_dep_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                        z3.BitVecSort(32), z3.BitVecSort(64))
UF_PD_CLS = z3.Function("mako_pd_cls_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                        z3.BitVecSort(32), z3.BitVecSort(64))
UF_SH_W0 = z3.Function("mako_bt_sh0_uf", z3.BitVecSort(64), z3.BitVecSort(64))
UF_SH_W1 = z3.Function("mako_bt_sh1_uf", z3.BitVecSort(64), z3.BitVecSort(64))
UF_SH_W2 = z3.Function("mako_bt_sh2_uf", z3.BitVecSort(64), z3.BitVecSort(64))
UF_SH_W3 = z3.Function("mako_bt_sh3_uf", z3.BitVecSort(64), z3.BitVecSort(64))
UF_DEC_RC = z3.Function("mako_bt_dec_rc_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                        z3.BitVecSort(64))
UF_DEC_MS = z3.Function("mako_bt_dec_ms_uf", z3.BitVecSort(64), z3.BitVecSort(64),
                        z3.BitVecSort(64))


def _disjoint(a, alen, b, blen):
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _is_valid_ms(v):
    return z3.And(z3.ULT(v, bv64(1000)), z3.URem(v, bv64(200)) == bv64(0))


def _sat_add(a, b):
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(U64_MAX), s)


def _sat_sub(a, b):
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _emit_obl(st, obligations, name, cond):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((name, z3.Implies(pcond, cond)))


# --- 1. mako_sat_mul_u64 ---
def _sm_post(e, x):
    a, b = e.regs[0], e.regs[1]
    prod = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, prod)
    lo = z3.Extract(63, 0, prod)
    return x.regs[0] == z3.If(hi == bv64(0), lo, bv64(U64_MAX))


# --- 2. mako_basetime_is_valid_millis ---
def _vm_post(e, x):
    return x.regs[0] == z3.If(_is_valid_ms(e.regs[0]), bv64(1), bv64(0))


# --- 3. mako_basetime_decode_slot ---
def _ds_setup(st):
    p = st.regs[0]
    st.regions.append(MemRegion("slot", p, bv64(32), writable=False))
    st.path_conds.append(z3.ULE(p, p + bv64(32)))


def _ds_post(e, x):
    p = e.regs[0]
    hi = z3.ZeroExt(56, load_le(e.mem, p + bv64(30), 1))
    lo = z3.ZeroExt(56, load_le(e.mem, p + bv64(31), 1))
    return x.regs[0] == ((hi << bv64(8)) | lo)


# --- 4. mako_basetime_encode_calldata ---
def _ec_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(36), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(36)))
    st.path_conds.append(_disjoint(out, bv64(36), st.sp - bv64(256), bv64(512)))


def _ec_post(e, x):
    out, ms = e.regs[0], e.regs[1]
    ok = _is_valid_ms(ms)
    pad_zero = z3.And(
        load_le(x.mem, out + bv64(4), 8) == bv64(0),
        load_le(x.mem, out + bv64(12), 8) == bv64(0),
        load_le(x.mem, out + bv64(20), 8) == bv64(0),
        load_le(x.mem, out + bv64(28), 4) == z3.BitVecVal(0, 32),
        load_le(x.mem, out + bv64(32), 2) == z3.BitVecVal(0, 16),
    )
    be_hi = z3.Extract(15, 8, ms)
    be_lo = z3.Extract(7, 0, ms)
    return z3.If(
        ok,
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out, 4) == z3.BitVecVal(SELECTOR_LE, 32),
            pad_zero,
            load_le(x.mem, out + bv64(34), 1) == be_hi,
            load_le(x.mem, out + bv64(35), 1) == be_lo,
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


# --- 5. mako_basetime_decode_calldata ---
def _dc_setup(st):
    out, buf, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.regions.append(MemRegion("buf", buf, n, writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(8)))
    st.path_conds.append(z3.ULE(buf, buf + n))
    st.path_conds.append(_disjoint(out, bv64(8), buf, n))
    st.path_conds.append(_disjoint(out, bv64(8), st.sp - bv64(256), bv64(512)))


def _dc_post(e, x):
    out, buf, n = e.regs[0], e.regs[1], e.regs[2]
    pad_zero = z3.And(
        load_le(e.mem, buf + bv64(4), 8) == bv64(0),
        load_le(e.mem, buf + bv64(12), 8) == bv64(0),
        load_le(e.mem, buf + bv64(20), 8) == bv64(0),
        load_le(e.mem, buf + bv64(28), 4) == z3.BitVecVal(0, 32),
        load_le(e.mem, buf + bv64(32), 2) == z3.BitVecVal(0, 16),
    )
    ms = (z3.ZeroExt(56, load_le(e.mem, buf + bv64(34), 1)) << bv64(8)) | z3.ZeroExt(
        56, load_le(e.mem, buf + bv64(35), 1)
    )
    ok = z3.And(
        n == bv64(36),
        load_le(e.mem, buf, 4) == z3.BitVecVal(SELECTOR_LE, 32),
        pad_zero,
        _is_valid_ms(ms),
    )
    return z3.If(
        ok,
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out, 8) == ms),
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
        ),
    )


# --- 6. mako_basetime_timestamp_ms ---
def _ts_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(8)))
    st.path_conds.append(_disjoint(out, bv64(8), st.sp - bv64(256), bv64(512)))


def _ts_post(e, x):
    out, sec, ms = e.regs[0], e.regs[1], e.regs[2]
    valid = _is_valid_ms(ms)
    total = z3.ZeroExt(64, sec) * z3.BitVecVal(1000, 128) + z3.ZeroExt(64, ms)
    fits = z3.ULE(total, z3.BitVecVal(U64_MAX, 128))
    return z3.If(
        z3.Not(valid),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            fits,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, out, 8) == z3.Extract(63, 0, total),
            ),
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        ),
    )


# --- 7. mako_basetime_validate_deposit ---
def _vd_setup(st):
    out, tx = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.regions.append(MemRegion("tx", tx, bv64(TX_SIZE), writable=False))
    st.path_conds.append(z3.ULE(out, out + bv64(8)))
    st.path_conds.append(z3.ULE(tx, tx + bv64(TX_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(8), tx, bv64(TX_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(8), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(tx, bv64(TX_SIZE), st.sp - bv64(256), bv64(512)))


def _vd_call(st, target, obligations):
    if target == "mako_predeploy_is_depositor":
        p = st.regs[0]
        w0 = load_le(st.mem, p, 8)
        w1 = load_le(st.mem, p + bv64(8), 8)
        w2 = load_le(st.mem, p + bv64(16), 4)
        st.regs[0] = UF_IS_DEP(w0, w1, w2)
        return True
    if target == "mako_predeploy_classify":
        p = st.regs[0]
        w0 = load_le(st.mem, p, 8)
        w1 = load_le(st.mem, p + bv64(8), 8)
        w2 = load_le(st.mem, p + bv64(16), 4)
        st.regs[0] = UF_PD_CLS(w0, w1, w2)
        return True
    if target == "mako_source_hash_base_time":
        dst, blk = st.regs[0], st.regs[1]
        st.mem = store_le(st.mem, dst, UF_SH_W0(blk), 8)
        st.mem = store_le(st.mem, dst + bv64(8), UF_SH_W1(blk), 8)
        st.mem = store_le(st.mem, dst + bv64(16), UF_SH_W2(blk), 8)
        st.mem = store_le(st.mem, dst + bv64(24), UF_SH_W3(blk), 8)
        return True
    if target == "mako_basetime_decode_calldata":
        out, inp, n = st.regs[0], st.regs[1], st.regs[2]
        rc = UF_DEC_RC(inp, n)
        ms = UF_DEC_MS(inp, n)
        st.regs[0] = rc
        cur = load_le(st.mem, out, 8)
        st.mem = store_le(st.mem, out, z3.If(rc == bv64(MAKO_OK), ms, cur), 8)
        return True
    return False


def _vd_post(e, x):
    out, tx, blk = e.regs[0], e.regs[1], e.regs[2]
    hdr_ok = z3.And(
        load_le(e.mem, tx + bv64(TX_TYPE), 8) == bv64(MAKO_TX_DEPOSIT),
        (load_le(e.mem, tx + bv64(TX_FLAGS), 8) & bv64(5)) == bv64(1),
        load_le(e.mem, tx + bv64(TX_GAS_LIMIT), 8) == bv64(MAKO_REGOLITH_SYSTEM_TX_GAS),
        load_le(e.mem, tx + bv64(TX_MINT_LO), 8) == bv64(0),
        load_le(e.mem, tx + bv64(TX_MINT_LO + 8), 8) == bv64(0),
        load_le(e.mem, tx + bv64(TX_VALUE), 8) == bv64(0),
        load_le(e.mem, tx + bv64(TX_VALUE + 8), 8) == bv64(0),
        load_le(e.mem, tx + bv64(TX_VALUE + 16), 8) == bv64(0),
        load_le(e.mem, tx + bv64(TX_VALUE + 24), 8) == bv64(0),
    )
    from_ok = (
        UF_IS_DEP(
            load_le(e.mem, tx + bv64(TX_FROM), 8),
            load_le(e.mem, tx + bv64(TX_FROM + 8), 8),
            load_le(e.mem, tx + bv64(TX_FROM + 16), 4),
        )
        == bv64(1)
    )
    to_ok = (
        UF_PD_CLS(
            load_le(e.mem, tx + bv64(TX_TO), 8),
            load_le(e.mem, tx + bv64(TX_TO + 8), 8),
            load_le(e.mem, tx + bv64(TX_TO + 16), 4),
        )
        == bv64(MAKO_PREDEPLOY_BASE_TIME)
    )
    sh_ok = z3.And(
        load_le(e.mem, tx + bv64(TX_SOURCE_HASH), 8) == UF_SH_W0(blk),
        load_le(e.mem, tx + bv64(TX_SOURCE_HASH + 8), 8) == UF_SH_W1(blk),
        load_le(e.mem, tx + bv64(TX_SOURCE_HASH + 16), 8) == UF_SH_W2(blk),
        load_le(e.mem, tx + bv64(TX_SOURCE_HASH + 24), 8) == UF_SH_W3(blk),
    )
    inp = load_le(e.mem, tx + bv64(TX_INPUT), 8)
    ilen = load_le(e.mem, tx + bv64(TX_INPUT + 8), 8)
    dec_rc = UF_DEC_RC(inp, ilen)
    dec_ms = UF_DEC_MS(inp, ilen)
    pre_ok = z3.And(hdr_ok, from_ok, to_ok, sh_ok)
    return z3.If(
        pre_ok,
        z3.And(
            x.regs[0] == dec_rc,
            z3.Implies(dec_rc == bv64(MAKO_OK), load_le(x.mem, out, 8) == dec_ms),
        ),
        z3.And(
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            load_le(x.mem, out, 8) == load_le(e.mem, out, 8),
        ),
    )


# --- 8. mako_denim_activation_block ---
def _sched_setup(st):
    s = st.regs[0]
    st.regions.append(MemRegion("sched", s, bv64(DENIM_SCHED_SIZE), writable=False))
    st.path_conds.append(z3.ULE(s, s + bv64(DENIM_SCHED_SIZE)))
    st.path_conds.append(_disjoint(s, bv64(DENIM_SCHED_SIZE), st.sp - bv64(256), bv64(512)))


def _dab_post(e, x):
    s = e.regs[0]
    gen_ts = load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8)
    iv = load_le(e.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8)
    act_ts = load_le(e.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8)
    diff = _sat_sub(act_ts, gen_ts)
    q = z3.UDiv(diff, iv)
    r = diff - q * iv
    div_ceil = q + z3.If(r != bv64(0), bv64(1), bv64(0))
    return x.regs[0] == z3.If(iv == bv64(0), bv64(0), div_ceil)


# --- 9. mako_denim_is_subsecond_active ---
def _disa_call(st, target, obligations):
    if target == "mako_denim_activation_block":
        s = st.regs[0]
        gen_ts = load_le(st.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8)
        iv = load_le(st.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8)
        act_ts = load_le(st.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8)
        st.regs[0] = UF_ACT_BLK(gen_ts, iv, act_ts)
        return True
    return False


def _disa_post(e, x):
    s, blk = e.regs[0], e.regs[1]
    gen_num = load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_NUM), 8)
    gen_ts = load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8)
    iv = load_le(e.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8)
    act_ts = load_le(e.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8)
    since = _sat_sub(blk, gen_num)
    act = UF_ACT_BLK(gen_ts, iv, act_ts)
    return x.regs[0] == z3.If(z3.UGE(since, act), bv64(1), bv64(0))


# --- 10. mako_denim_block_timestamp_ms ---
def _dtms_call(st, target, obligations):
    if target == "mako_denim_activation_block":
        return _disa_call(st, target, obligations)
    if target == "mako_sat_mul_u64":
        st.regs[0] = UF_SAT_MUL(st.regs[0], st.regs[1])
        return True
    return False


def _dtms_post(e, x):
    s, blk = e.regs[0], e.regs[1]
    gen_num = load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_NUM), 8)
    gen_ts = load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8)
    iv = load_le(e.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8)
    act_ts = load_le(e.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8)
    since = _sat_sub(blk, gen_num)
    act = UF_ACT_BLK(gen_ts, iv, act_ts)
    pre = UF_SAT_MUL(_sat_add(gen_ts, UF_SAT_MUL(since, iv)), bv64(1000))
    act_ms = UF_SAT_MUL(_sat_add(gen_ts, UF_SAT_MUL(act, iv)), bv64(1000))
    post = _sat_add(act_ms, UF_SAT_MUL(since - act, bv64(200)))
    return x.regs[0] == z3.If(z3.ULT(since, act), pre, post)


# --- 11. mako_denim_block_timestamp_parts ---
def _dtp_setup(st):
    out_s, out_m, s = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out_sec", out_s, bv64(8), writable=True))
    st.regions.append(MemRegion("out_ms", out_m, bv64(8), writable=True))
    st.regions.append(MemRegion("sched", s, bv64(DENIM_SCHED_SIZE), writable=False))
    st.path_conds.append(z3.ULE(out_s, out_s + bv64(8)))
    st.path_conds.append(z3.ULE(out_m, out_m + bv64(8)))
    st.path_conds.append(z3.ULE(s, s + bv64(DENIM_SCHED_SIZE)))
    st.path_conds.append(_disjoint(out_s, bv64(8), out_m, bv64(8)))
    st.path_conds.append(_disjoint(out_s, bv64(8), s, bv64(DENIM_SCHED_SIZE)))
    st.path_conds.append(_disjoint(out_m, bv64(8), s, bv64(DENIM_SCHED_SIZE)))
    st.path_conds.append(_disjoint(out_s, bv64(8), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(out_m, bv64(8), st.sp - bv64(256), bv64(512)))
    st.path_conds.append(_disjoint(s, bv64(DENIM_SCHED_SIZE), st.sp - bv64(256), bv64(512)))


def _dtp_call(st, target, obligations):
    if target == "mako_denim_block_timestamp_ms":
        s, blk = st.regs[0], st.regs[1]
        st.regs[0] = UF_TS_MS(
            load_le(st.mem, s + bv64(DENIM_SCHED_GENESIS_NUM), 8),
            load_le(st.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8),
            load_le(st.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8),
            load_le(st.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8),
            blk,
        )
        return True
    return False


def _dtp_post(e, x):
    out_s, out_m, s, blk = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ms = UF_TS_MS(
        load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_NUM), 8),
        load_le(e.mem, s + bv64(DENIM_SCHED_GENESIS_TS), 8),
        load_le(e.mem, s + bv64(DENIM_SCHED_LEGACY_INTERVAL), 8),
        load_le(e.mem, s + bv64(DENIM_SCHED_ACTIVATION_TS), 8),
        blk,
    )
    q = z3.UDiv(ms, bv64(1000))
    return z3.And(
        load_le(x.mem, out_s, 8) == q,
        load_le(x.mem, out_m, 8) == (ms - q * bv64(1000)),
    )


for _spec in (
    ProofSpec(name="mako_sat_mul_u64", postcond=_sm_post),
    ProofSpec(name="mako_basetime_is_valid_millis", postcond=_vm_post),
    ProofSpec(name="mako_basetime_decode_slot", setup=_ds_setup, postcond=_ds_post),
    ProofSpec(name="mako_basetime_encode_calldata", setup=_ec_setup, postcond=_ec_post),
    ProofSpec(name="mako_basetime_decode_calldata", setup=_dc_setup, postcond=_dc_post),
    ProofSpec(name="mako_basetime_timestamp_ms", setup=_ts_setup, postcond=_ts_post),
    ProofSpec(
        name="mako_basetime_validate_deposit",
        setup=_vd_setup,
        call_handler=_vd_call,
        postcond=_vd_post,
    ),
    ProofSpec(name="mako_denim_activation_block", setup=_sched_setup, postcond=_dab_post),
    ProofSpec(
        name="mako_denim_is_subsecond_active",
        setup=_sched_setup,
        call_handler=_disa_call,
        postcond=_disa_post,
    ),
    ProofSpec(
        name="mako_denim_block_timestamp_ms",
        setup=_sched_setup,
        call_handler=_dtms_call,
        postcond=_dtms_post,
    ),
    ProofSpec(
        name="mako_denim_block_timestamp_parts",
        setup=_dtp_setup,
        call_handler=_dtp_call,
        postcond=_dtp_post,
    ),
):
    register_spec(_spec)
