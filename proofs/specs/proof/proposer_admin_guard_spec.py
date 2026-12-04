"""Formal Z3 specifications for Proposer Admin RPC, PerChainConfig, Anchor & AttemptReporter."""

import z3
from aarch64_sem import MemRegion, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13

ADM_METH_START = 1
ADM_METH_STOP = 2
ADM_METH_RUNNING = 3
ADM_RESP_NULL = 0
ADM_RESP_BOOL = 1
ADM_RESP_ERROR = 2
ADM_SIZE = 64
ADM_RUNNING = 0
ADM_START_COUNT = 8
ADM_STOP_COUNT = 16
ADM_LAST_CHANGE_TS = 24
ADM_LOCKED = 32
ADM_REQ_COUNT = 40
ADM_ERR_COUNT = 48

PCC_BINARY_SIZE = 212
PCC_SIZE = 256
PCC_CHAIN_ID = 0
PCC_L2_NUM = 16
PCC_L2_TIME = 24
PCC_GAS_LIMIT = 32
PCC_BLOCK_TIME = 40
PCC_L1_HASH = 48
PCC_L2_HASH = 80
PCC_SCALAR = 112
PCC_OVERHEAD = 144
PCC_BATCHER_ADDR = 176
PCC_DEPOSIT_ADDR = 196
PCC_SYSCFG_ADDR = 216

ANC_ACT_WAIT = 0
ANC_ACT_SUBMIT = 1
ANC_ACT_SKIP = 2
ANC_ACT_INVALIDATE = 3
ANC_PRE_BLACKLISTED = 1
ANC_PRE_RETIRED = 2
ANC_PRE_PAUSED = 4
ANC_PRE_RESPECTED = 8
ANC_SIZE = 128
ANC_HAS_CACHED = 0
ANC_L2_BLOCK = 8
ANC_ROOT = 16
ANC_ANCHOR_GAME = 48
ANC_NEXT_GAME = 68
ANC_UPDATED_TOTAL = 88
ANC_SKIPPED_TOTAL = 96
ANC_ERROR_TOTAL = 104
ANC_LAST_L2_SET = 112

AREP_ACT_WAIT = 0
AREP_ACT_SUBMIT = 1
AREP_ACT_REPROVE = 2
AREP_ACT_DROP = 3
AREP_ACT_IGNORE = 4
AREP_DROP_RETRIES_EXH = 4
AREP_SIZE = 64
AREP_TEE_OBTAINED = 0
AREP_TEE_FALLBACK = 8
AREP_PROOF_RETRIES = 16
AREP_RETRIES_EXHAUSTED = 24
AREP_SUBMIT_TOTAL = 32
AREP_DROP_TOTAL = 40
AREP_IGNORE_TOTAL = 48
AREP_WAIT_TOTAL = 56

JSON_W_LEN = 16

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)


def _bswap64(v):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _ro_ascii(mem, base, s):
    return z3.And(*[load_le(mem, base + bv64(i), 1) == z3.BitVecVal(ord(c), 8)
                    for i, c in enumerate(s)])


# 1. mako_adm_parse_method(method, len)
def _setup_adm_parse(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("method", _A_BASE, bv64(32), False))


def _post_adm_parse(entry, st):
    ln = entry.regs[1]
    is_start = z3.And(ln == bv64(19), _ro_ascii(entry.mem, _A_BASE, "admin_startProposer"))
    is_stop = z3.And(ln == bv64(18), _ro_ascii(entry.mem, _A_BASE, "admin_stopProposer"))
    is_run = z3.And(ln == bv64(21), _ro_ascii(entry.mem, _A_BASE, "admin_proposerRunning"))
    expected = z3.If(
        is_start, bv64(ADM_METH_START),
        z3.If(is_stop, bv64(ADM_METH_STOP),
              z3.If(is_run, bv64(ADM_METH_RUNNING), bv64(MAKO_ERR_NOT_FOUND))),
    )
    return st.regs[0] == expected


register_spec(ProofSpec(
    name="mako_adm_parse_method",
    setup=_setup_adm_parse,
    postcond=_post_adm_parse,
))


# 2. mako_adm_dispatch(st, method_id, now_ts, out_running)
def _setup_adm_dispatch(st):
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    st.regions.append(MemRegion("adm", _A_BASE, bv64(ADM_SIZE), True))
    st.regions.append(MemRegion("out_run", _B_BASE, bv64(8), True))


def _post_adm_dispatch(entry, st):
    meth = entry.regs[1]
    now = entry.regs[2]
    locked = load_le(entry.mem, _A_BASE + bv64(ADM_LOCKED), 8)
    run0 = load_le(entry.mem, _A_BASE + bv64(ADM_RUNNING), 8)
    start0 = load_le(entry.mem, _A_BASE + bv64(ADM_START_COUNT), 8)
    stop0 = load_le(entry.mem, _A_BASE + bv64(ADM_STOP_COUNT), 8)
    req0 = load_le(entry.mem, _A_BASE + bv64(ADM_REQ_COUNT), 8)
    err0 = load_le(entry.mem, _A_BASE + bv64(ADM_ERR_COUNT), 8)
    return z3.And(
        z3.Implies(
            meth == bv64(ADM_METH_RUNNING),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, _B_BASE, 8) == run0,
                load_le(st.mem, _A_BASE + bv64(ADM_REQ_COUNT), 8) == req0 + bv64(1),
            ),
        ),
        z3.Implies(
            z3.And(meth == bv64(ADM_METH_START), locked == bv64(0)),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, _A_BASE + bv64(ADM_RUNNING), 8) == bv64(1),
                load_le(st.mem, _B_BASE, 8) == bv64(1),
                load_le(st.mem, _A_BASE + bv64(ADM_START_COUNT), 8) == start0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(ADM_LAST_CHANGE_TS), 8) == now,
            ),
        ),
        z3.Implies(
            z3.And(meth == bv64(ADM_METH_STOP), locked == bv64(0)),
            z3.And(
                st.regs[0] == bv64(MAKO_OK),
                load_le(st.mem, _A_BASE + bv64(ADM_RUNNING), 8) == bv64(0),
                load_le(st.mem, _B_BASE, 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(ADM_STOP_COUNT), 8) == stop0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(ADM_LAST_CHANGE_TS), 8) == now,
            ),
        ),
        z3.Implies(
            z3.And(z3.Or(meth == bv64(ADM_METH_START), meth == bv64(ADM_METH_STOP)),
                   locked != bv64(0)),
            z3.And(
                st.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(st.mem, _A_BASE + bv64(ADM_ERR_COUNT), 8) == err0 + bv64(1),
            ),
        ),
        z3.Implies(
            z3.And(meth != bv64(ADM_METH_START), meth != bv64(ADM_METH_STOP),
                   meth != bv64(ADM_METH_RUNNING)),
            z3.And(
                st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
                load_le(st.mem, _A_BASE + bv64(ADM_ERR_COUNT), 8) == err0 + bv64(1),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_adm_dispatch",
    setup=_setup_adm_dispatch,
    postcond=_post_adm_dispatch,
))


# 3. mako_adm_encode_rpc_response(out, out_cap, req_id, kind, val, out_len)
def _setup_adm_encode(st):
    st.regs[0] = _A_BASE
    st.regs[5] = _B_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(256), True))
    st.regions.append(MemRegion("out_len", _B_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))


def _call_adm_encode(st, sym, obligations):
    cid = len(obligations)
    if sym == "mako_json_w_init":
        w = st.regs[0]
        dst = st.regs[1]
        cap = st.regs[2]
        check_mem_access(st, w, 24, True, obligations, "jw_init")
        st.mem = store_le(st.mem, w, dst, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        clobber_caller_saved(st, f"jwi_{cid}")
        return True
    if sym in ("mako_json_w_raw", "mako_json_w_u64"):
        w = st.regs[0]
        check_mem_access(st, w, 24, True, obligations, f"jw_{cid}")
        if sym == "mako_json_w_raw":
            src = st.regs[1]
            ln = st.regs[2]
            if z3.is_bv_value(ln):
                check_mem_access(st, src, ln.as_long(), False, obligations, f"jwr_s_{cid}")
        clobber_caller_saved(st, f"jwo_{cid}")
        rc = z3.BitVec(f"jw_rc_{cid}", 64)
        new_len = z3.BitVec(f"jw_len_{cid}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(z3.ULE(new_len, bv64(256)))
        st.mem = store_le(st.mem, w + bv64(JSON_W_LEN), new_len, 8)
        st.regs[0] = rc
        return True
    return False


def _post_adm_encode(entry, st):
    kind = entry.regs[3]
    return z3.And(
        z3.Implies(z3.UGT(kind, bv64(ADM_RESP_ERROR)), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.ULE(kind, bv64(ADM_RESP_ERROR)),
            z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
        ),
        z3.Implies(st.regs[0] == bv64(MAKO_OK), z3.ULE(load_le(st.mem, _B_BASE, 8), bv64(256))),
    )


register_spec(ProofSpec(
    name="mako_adm_encode_rpc_response",
    setup=_setup_adm_encode,
    call_handler=_call_adm_encode,
    postcond=_post_adm_encode,
))


# 4. mako_pcc_force_defaults(cfg)
def _setup_pcc_defaults(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("cfg", _A_BASE, bv64(PCC_SIZE), True))


def _post_pcc_defaults(entry, st):
    return z3.And(
        load_le(st.mem, _A_BASE + bv64(PCC_BLOCK_TIME), 8) == bv64(1),
        load_le(st.mem, _A_BASE + bv64(PCC_L2_NUM), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(PCC_OVERHEAD), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(PCC_OVERHEAD + 8), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(PCC_OVERHEAD + 16), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(PCC_OVERHEAD + 24), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_pcc_force_defaults",
    setup=_setup_pcc_defaults,
    postcond=_post_pcc_defaults,
))


# 5. mako_pcc_marshal_binary(out, out_cap, cfg)
def _setup_pcc_marshal(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(256), True))
    st.regions.append(MemRegion("cfg", _B_BASE, bv64(PCC_SIZE), False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))


def _post_pcc_marshal(entry, st):
    cap = entry.regs[1]
    cid = load_le(entry.mem, _B_BASE + bv64(PCC_CHAIN_ID), 8)
    l2t = load_le(entry.mem, _B_BASE + bv64(PCC_L2_TIME), 8)
    glim = load_le(entry.mem, _B_BASE + bv64(PCC_GAS_LIMIT), 8)
    return z3.And(
        z3.Implies(z3.ULT(cap, bv64(PCC_BINARY_SIZE)), st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
        z3.Implies(
            z3.UGE(cap, bv64(PCC_BINARY_SIZE)),
            z3.And(
                st.regs[0] == bv64(PCC_BINARY_SIZE),
                load_le(st.mem, _A_BASE + bv64(0), 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(8), 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(16), 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(24), 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(32), 8) == _bswap64(cid),
                load_le(st.mem, _A_BASE + bv64(40), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_L1_HASH), 8),
                load_le(st.mem, _A_BASE + bv64(72), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_L2_HASH), 8),
                load_le(st.mem, _A_BASE + bv64(104), 8) == _bswap64(l2t),
                load_le(st.mem, _A_BASE + bv64(112), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_BATCHER_ADDR), 8),
                load_le(st.mem, _A_BASE + bv64(132), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_SCALAR), 8),
                load_le(st.mem, _A_BASE + bv64(164), 8) == _bswap64(glim),
                load_le(st.mem, _A_BASE + bv64(172), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_DEPOSIT_ADDR), 8),
                load_le(st.mem, _A_BASE + bv64(192), 8)
                == load_le(entry.mem, _B_BASE + bv64(PCC_SYSCFG_ADDR), 8),
                load_le(st.mem, _A_BASE + bv64(208), 4)
                == load_le(entry.mem, _B_BASE + bv64(PCC_SYSCFG_ADDR + 16), 4),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_pcc_marshal_binary",
    setup=_setup_pcc_marshal,
    postcond=_post_pcc_marshal,
))


# 6. mako_pcc_hash(out_hash, cfg)
def _setup_pcc_hash(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("out_hash", _A_BASE, bv64(32), True))
    st.regions.append(MemRegion("cfg", _B_BASE, bv64(PCC_SIZE), False))


def _call_pcc_hash(st, sym, obligations):
    cid = len(obligations)
    if sym == "mako_pcc_marshal_binary":
        out = st.regs[0]
        cfg = st.regs[2]
        check_mem_access(st, out, PCC_BINARY_SIZE, True, obligations, "pm_out")
        check_mem_access(st, cfg, PCC_SIZE, False, obligations, "pm_cfg")
        clobber_caller_saved(st, f"pm_{cid}")
        st.regs[0] = bv64(PCC_BINARY_SIZE)
        return True
    if sym == "mako_keccak256":
        out = st.regs[0]
        inp = st.regs[1]
        check_mem_access(st, out, 32, True, obligations, "kec_out")
        check_mem_access(st, inp, PCC_BINARY_SIZE, False, obligations, "kec_in")
        clobber_caller_saved(st, f"kec_{cid}")
        for k in range(4):
            st.mem = store_le(st.mem, out + bv64(8 * k), z3.BitVec(f"pk_{k}_{cid}", 64), 8)
        return True
    return False


register_spec(ProofSpec(
    name="mako_pcc_hash",
    setup=_setup_pcc_hash,
    call_handler=_call_pcc_hash,
    postcond=lambda entry, st: st.regs[0] == bv64(MAKO_OK),
))


# 7. mako_anc_cache_lookup(cache, anchor_l2, anchor_root, anchor_game, out_next_game)
def _setup_anc_lookup(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regs[4] = _D_BASE
    st.regions.append(MemRegion("cache", _A_BASE, bv64(ANC_SIZE), True))
    st.regions.append(MemRegion("root", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("agame", _C_BASE, bv64(20), False))
    st.regions.append(MemRegion("out_next", _D_BASE, bv64(20), True))


def _call_anc_lookup(st, sym, obligations):
    cid = len(obligations)
    if sym == "mako_bytes_eq":
        a, b, ln = st.regs[0], st.regs[1], st.regs[2]
        n = ln.as_long() if z3.is_bv_value(ln) else 32
        check_mem_access(st, a, n, False, obligations, f"eq_a_{cid}")
        check_mem_access(st, b, n, False, obligations, f"eq_b_{cid}")
        clobber_caller_saved(st, f"eq_{cid}")
        res = z3.BitVec(f"eq_r_{cid}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return True
    if sym == "mako_bytes_copy":
        dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
        n = ln.as_long() if (z3.is_bv_value(ln) and ln.as_long() <= 64) else 20
        check_mem_access(st, dst, n, True, obligations, f"cp_d_{cid}")
        check_mem_access(st, src, n, False, obligations, f"cp_s_{cid}")
        clobber_caller_saved(st, f"cp_{cid}")
        orig_mem = st.mem
        for k in range(n):
            st.mem = store_le(st.mem, dst + bv64(k), load_le(orig_mem, src + bv64(k), 1), 1)
        return True
    return False


def _post_anc_lookup(entry, st):
    has0 = load_le(entry.mem, _A_BASE + bv64(ANC_HAS_CACHED), 8)
    l20 = load_le(entry.mem, _A_BASE + bv64(ANC_L2_BLOCK), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(z3.Or(has0 == bv64(0), l20 != entry.regs[1]), st.regs[0] == bv64(0)),
        z3.Implies(
            st.regs[0] == bv64(0),
            load_le(st.mem, _A_BASE + bv64(ANC_HAS_CACHED), 8) == bv64(0),
        ),
        z3.Implies(
            st.regs[0] == bv64(1),
            load_le(st.mem, _D_BASE, 8) == load_le(entry.mem, _A_BASE + bv64(ANC_NEXT_GAME), 8),
        ),
    )


register_spec(ProofSpec(
    name="mako_anc_cache_lookup",
    setup=_setup_anc_lookup,
    call_handler=_call_anc_lookup,
    postcond=_post_anc_lookup,
))


# 8. mako_anc_cache_store(cache, anchor_l2, anchor_root, anchor_game, next_game)
def _setup_anc_store(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regs[4] = _D_BASE
    st.regions.append(MemRegion("cache", _A_BASE, bv64(ANC_SIZE), True))
    st.regions.append(MemRegion("root", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("agame", _C_BASE, bv64(20), False))
    st.regions.append(MemRegion("ngame", _D_BASE, bv64(20), False))


def _post_anc_store(entry, st):
    return z3.And(
        load_le(st.mem, _A_BASE + bv64(ANC_HAS_CACHED), 8) == bv64(1),
        load_le(st.mem, _A_BASE + bv64(ANC_L2_BLOCK), 8) == entry.regs[1],
        load_le(st.mem, _A_BASE + bv64(ANC_ROOT), 8) == load_le(entry.mem, _B_BASE, 8),
        load_le(st.mem, _A_BASE + bv64(ANC_ANCHOR_GAME), 8) == load_le(entry.mem, _C_BASE, 8),
        load_le(st.mem, _A_BASE + bv64(ANC_NEXT_GAME), 8) == load_le(entry.mem, _D_BASE, 8),
    )


register_spec(ProofSpec(
    name="mako_anc_cache_store",
    setup=_setup_anc_store,
    postcond=_post_anc_store,
))


# 9. mako_anc_eval_step(cache, game_status, is_finalized, preflight_flags, game_l2, anchor_l2)
def _setup_anc_eval(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("cache", _A_BASE, bv64(ANC_SIZE), True))


def _post_anc_eval(entry, st):
    gs = entry.regs[1]
    fin = entry.regs[2]
    pf = entry.regs[3]
    gl2 = entry.regs[4]
    al2 = entry.regs[5]
    skip0 = load_le(entry.mem, _A_BASE + bv64(ANC_SKIPPED_TOTAL), 8)
    perm_inelig = (pf & bv64(ANC_PRE_BLACKLISTED | ANC_PRE_RETIRED)) != bv64(0)
    paused = (pf & bv64(ANC_PRE_PAUSED)) != bv64(0)
    respected = (pf & bv64(ANC_PRE_RESPECTED)) != bv64(0)
    expected = z3.If(
        gs == bv64(0), bv64(ANC_ACT_WAIT),
        z3.If(
            gs != bv64(2), bv64(ANC_ACT_INVALIDATE),
            z3.If(
                fin == bv64(0), bv64(ANC_ACT_WAIT),
                z3.If(
                    perm_inelig, bv64(ANC_ACT_SKIP),
                    z3.If(
                        z3.Or(paused, z3.Not(respected)), bv64(ANC_ACT_WAIT),
                        z3.If(z3.ULE(gl2, al2), bv64(ANC_ACT_SKIP), bv64(ANC_ACT_SUBMIT)),
                    ),
                ),
            ),
        ),
    )
    return z3.And(
        st.regs[0] == expected,
        z3.Implies(
            expected == bv64(ANC_ACT_INVALIDATE),
            load_le(st.mem, _A_BASE + bv64(ANC_HAS_CACHED), 8) == bv64(0),
        ),
        z3.Implies(
            expected == bv64(ANC_ACT_SKIP),
            load_le(st.mem, _A_BASE + bv64(ANC_SKIPPED_TOTAL), 8) == skip0 + bv64(1),
        ),
    )


register_spec(ProofSpec(
    name="mako_anc_eval_step",
    setup=_setup_anc_eval,
    postcond=_post_anc_eval,
))


# 10. mako_anc_record_tx_result(cache, succeeded, game_l2)
def _setup_anc_tx(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("cache", _A_BASE, bv64(ANC_SIZE), True))


def _post_anc_tx(entry, st):
    ok = entry.regs[1] != bv64(0)
    upd0 = load_le(entry.mem, _A_BASE + bv64(ANC_UPDATED_TOTAL), 8)
    err0 = load_le(entry.mem, _A_BASE + bv64(ANC_ERROR_TOTAL), 8)
    return z3.And(
        z3.Implies(
            ok,
            z3.And(
                load_le(st.mem, _A_BASE + bv64(ANC_HAS_CACHED), 8) == bv64(0),
                load_le(st.mem, _A_BASE + bv64(ANC_UPDATED_TOTAL), 8) == upd0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(ANC_LAST_L2_SET), 8) == entry.regs[2],
            ),
        ),
        z3.Implies(
            z3.Not(ok),
            load_le(st.mem, _A_BASE + bv64(ANC_ERROR_TOTAL), 8) == err0 + bv64(1),
        ),
    )


register_spec(ProofSpec(
    name="mako_anc_record_tx_result",
    setup=_setup_anc_tx,
    postcond=_post_anc_tx,
))


# 11. mako_arep_record_action(ctr, act_kind, detail)
def _setup_arep(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("ctr", _A_BASE, bv64(AREP_SIZE), True))


def _post_arep(entry, st):
    kind = entry.regs[1]
    det = entry.regs[2]
    t0 = load_le(entry.mem, _A_BASE + bv64(AREP_TEE_OBTAINED), 8)
    fb0 = load_le(entry.mem, _A_BASE + bv64(AREP_TEE_FALLBACK), 8)
    pr0 = load_le(entry.mem, _A_BASE + bv64(AREP_PROOF_RETRIES), 8)
    ex0 = load_le(entry.mem, _A_BASE + bv64(AREP_RETRIES_EXHAUSTED), 8)
    sb0 = load_le(entry.mem, _A_BASE + bv64(AREP_SUBMIT_TOTAL), 8)
    dr0 = load_le(entry.mem, _A_BASE + bv64(AREP_DROP_TOTAL), 8)
    ig0 = load_le(entry.mem, _A_BASE + bv64(AREP_IGNORE_TOTAL), 8)
    wt0 = load_le(entry.mem, _A_BASE + bv64(AREP_WAIT_TOTAL), 8)
    return z3.And(
        z3.Implies(z3.UGT(kind, bv64(AREP_ACT_IGNORE)), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.ULE(kind, bv64(AREP_ACT_IGNORE)), st.regs[0] == bv64(MAKO_OK)),
        z3.Implies(
            kind == bv64(AREP_ACT_WAIT),
            load_le(st.mem, _A_BASE + bv64(AREP_WAIT_TOTAL), 8) == wt0 + bv64(1),
        ),
        z3.Implies(
            kind == bv64(AREP_ACT_SUBMIT),
            z3.And(
                load_le(st.mem, _A_BASE + bv64(AREP_SUBMIT_TOTAL), 8) == sb0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(AREP_TEE_OBTAINED), 8)
                == z3.If((det & bv64(3)) == bv64(3), t0 + bv64(1), t0),
            ),
        ),
        z3.Implies(
            kind == bv64(AREP_ACT_REPROVE),
            z3.And(
                load_le(st.mem, _A_BASE + bv64(AREP_PROOF_RETRIES), 8) == pr0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(AREP_TEE_FALLBACK), 8)
                == z3.If((det & bv64(1)) != bv64(0), fb0 + bv64(1), fb0),
            ),
        ),
        z3.Implies(
            kind == bv64(AREP_ACT_DROP),
            z3.And(
                load_le(st.mem, _A_BASE + bv64(AREP_DROP_TOTAL), 8) == dr0 + bv64(1),
                load_le(st.mem, _A_BASE + bv64(AREP_RETRIES_EXHAUSTED), 8)
                == z3.If(det == bv64(AREP_DROP_RETRIES_EXH), ex0 + bv64(1), ex0),
            ),
        ),
        z3.Implies(
            kind == bv64(AREP_ACT_IGNORE),
            load_le(st.mem, _A_BASE + bv64(AREP_IGNORE_TOTAL), 8) == ig0 + bv64(1),
        ),
    )


register_spec(ProofSpec(
    name="mako_arep_record_action",
    setup=_setup_arep,
    postcond=_post_arep,
))
