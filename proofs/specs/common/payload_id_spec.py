"""Formal verification specs for src/common/consensus/payload_id.S."""
from __future__ import annotations

import z3

from aarch64_sem import check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4

SLICE_SIZE = 16
SHA256_CTX_SIZE = 112
BPATTR_SIZE = 160
BPATTR_FLAGS = 0
BPATTR_MIN_BASE_FEE = 136
BPATTR_WD_RLP_PTR = 144
BPATTR_WD_RLP_LEN = 152

BPATTR_F_HAS_EIP1559 = 16
BPATTR_F_HAS_MIN_BF = 32

MAX_TXS = 1 << 20
MAX_DECOMP = 10 * (1 << 20)

RAM_LO = 0x100000
RAM_HI = 0x700000000000


def _bound(addr, sz):
    s = bv64(sz) if isinstance(sz, int) else sz
    return z3.And(
        z3.UGE(addr, bv64(RAM_LO)),
        z3.ULE(addr, bv64(RAM_HI)),
        z3.ULE(s, bv64(RAM_HI) - addr),
    )


def _disjoint(a, alen, b, blen):
    la = bv64(alen) if isinstance(alen, int) else alen
    lb = bv64(blen) if isinstance(blen, int) else blen
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _add_region(st, name, base, length, writable):
    ln = bv64(length) if isinstance(length, int) else length
    st.regions.append(MemRegion(name, base, ln, writable=writable))


def _rev64(x):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(8)])


def _rev32(x):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(4)])


# ---------------------------------------------------------------------------
# 1. mako_pattr_encode_be64_update(Sha256Ctx *ctx, u64 val)
# ---------------------------------------------------------------------------
def _be64u_setup(st):
    ctx = st.regs[0]
    _add_region(st, "ctx", ctx, SHA256_CTX_SIZE, writable=True)
    st.path_conds.append(_bound(ctx, SHA256_CTX_SIZE))


def _be64u_call(st, target, obls):
    if target == "mako_sha256_update":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "sha_ctx")
        check_mem_access(st, st.regs[1], 8, False, obls, "sha_be64")
        obls.append(("be64u_len", z3.Implies(pcond, st.regs[2] == bv64(8))))
        clobber_caller_saved(st, "sha_upd")
        return True
    return False


def _be64u_post(e, x):
    return load_le(x.mem, e.sp - bv64(16), 8) == _rev64(e.regs[1])


register_spec(ProofSpec(
    name="mako_pattr_encode_be64_update",
    setup=_be64u_setup,
    call_handler=_be64u_call,
    postcond=_be64u_post,
))


# ---------------------------------------------------------------------------
# 2. mako_pattr_hash_txs(Sha256Ctx *ctx, const Slice *txs, u64 count) -> i64
# ---------------------------------------------------------------------------
def _htxs_setup(st):
    ctx, txs, cnt = st.regs[0], st.regs[1], st.regs[2]
    arr_sz = cnt << bv64(4)
    _add_region(st, "ctx", ctx, SHA256_CTX_SIZE, writable=True)
    _add_region(st, "txs", txs, arr_sz, writable=False)
    st.path_conds.extend([
        _bound(ctx, SHA256_CTX_SIZE),
        z3.Implies(
            z3.ULE(cnt, bv64(MAX_TXS)),
            z3.And(
                _bound(txs, arr_sz),
                _disjoint(ctx, SHA256_CTX_SIZE, txs, arr_sz),
            ),
        ),
    ])


def _htxs_call(st, target, obls):
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obls, "htxs_kout")
        clobber_caller_saved(st, "htxs_keccak")
        return True
    if target == "mako_sha256_update":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "htxs_sctx")
        check_mem_access(st, st.regs[1], 32, False, obls, "htxs_sbuf")
        obls.append(("htxs_slen", z3.Implies(pcond, st.regs[2] == bv64(32))))
        clobber_caller_saved(st, "htxs_sha")
        return True
    return False


def _htxs_inv(e, st):
    ctx, txs, cnt = e.regs[0], e.regs[1], e.regs[2]
    sp = st.sp
    cur, rem = st.regs[20], st.regs[21]
    return z3.And(
        sp == e.sp - bv64(80),
        z3.ULE(cnt, bv64(MAX_TXS)),
        z3.ULE(rem, cnt),
        st.regs[19] == ctx,
        cur == txs + ((cnt - rem) << bv64(4)),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
    )


def _htxs_var(_e, st):
    return st.regs[21]


def _htxs_post(e, x):
    return x.regs[0] == z3.If(
        z3.UGT(e.regs[2], bv64(MAX_TXS)),
        bv64(MAKO_ERR_BOUNDS),
        bv64(MAKO_OK),
    )


register_spec(ProofSpec(
    name="mako_pattr_hash_txs",
    setup=_htxs_setup,
    call_handler=_htxs_call,
    loops=[LoopInvariant(
        label=".Lpht_loop",
        invariant=_htxs_inv,
        variant=_htxs_var,
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=_htxs_post,
))


# ---------------------------------------------------------------------------
# 3. mako_pattr_hash_head(Sha256Ctx *ctx, const u8 parent[32], const MakoPayloadAttrs *a)
# ---------------------------------------------------------------------------
def _hhead_setup(st):
    ctx, parent, attrs = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "ctx", ctx, SHA256_CTX_SIZE, writable=True)
    _add_region(st, "parent", parent, 32, writable=False)
    _add_region(st, "attrs", attrs, BPATTR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(ctx, SHA256_CTX_SIZE),
        _bound(parent, 32),
        _bound(attrs, BPATTR_SIZE),
        _disjoint(ctx, SHA256_CTX_SIZE, parent, 32),
        _disjoint(ctx, SHA256_CTX_SIZE, attrs, BPATTR_SIZE),
    ])


def _hhead_call(st, target, obls):
    if target == "mako_sha256_update":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "hh_sctx")
        clobber_caller_saved(st, "hh_sha")
        return True
    if target == "mako_pattr_encode_be64_update":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "hh_be64")
        clobber_caller_saved(st, "hh_be64_clob")
        return True
    return False


def _hhead_post(_e, _x):
    return z3.BoolVal(True)


register_spec(ProofSpec(
    name="mako_pattr_hash_head",
    setup=_hhead_setup,
    call_handler=_hhead_call,
    postcond=_hhead_post,
))


# ---------------------------------------------------------------------------
# 4. mako_pattr_hash_tail(Sha256Ctx *ctx, const MakoPayloadAttrs *a) -> i64
# ---------------------------------------------------------------------------
_HTAIL_TX_RC = z3.BitVec("pattr_htail_tx_rc", 64)


def _htail_setup(st):
    ctx, attrs = st.regs[0], st.regs[1]
    _add_region(st, "ctx", ctx, SHA256_CTX_SIZE, writable=True)
    _add_region(st, "attrs", attrs, BPATTR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(ctx, SHA256_CTX_SIZE),
        _bound(attrs, BPATTR_SIZE),
        _disjoint(ctx, SHA256_CTX_SIZE, attrs, BPATTR_SIZE),
        z3.Or(_HTAIL_TX_RC == bv64(MAKO_OK), _HTAIL_TX_RC == bv64(MAKO_ERR_BOUNDS)),
    ])


def _htail_call(st, target, obls):
    if target == "mako_sha256_update":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "ht_sctx")
        clobber_caller_saved(st, "ht_sha")
        return True
    if target == "mako_pattr_encode_be64_update":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "ht_be64")
        clobber_caller_saved(st, "ht_be64_clob")
        return True
    if target == "mako_pattr_hash_txs":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "ht_txs")
        clobber_caller_saved(st, "ht_txs_clob")
        st.regs[0] = _HTAIL_TX_RC
        return True
    return False


def _htail_post(_e, x):
    return z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_BOUNDS))


register_spec(ProofSpec(
    name="mako_pattr_hash_tail",
    setup=_htail_setup,
    call_handler=_htail_call,
    postcond=_htail_post,
))


# ---------------------------------------------------------------------------
# 5. mako_pattr_payload_id(u8 out[8], const u8 parent[32], const MakoPayloadAttrs *a, u64 ver)
# ---------------------------------------------------------------------------
_PID_TAIL_RC = z3.BitVec("pattr_pid_tail_rc", 64)
_PID_DIG0 = z3.BitVec("pattr_pid_dig0", 64)


def _pid_setup(st):
    out, parent, attrs = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "out", out, 8, writable=True)
    _add_region(st, "parent", parent, 32, writable=False)
    _add_region(st, "attrs", attrs, BPATTR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(out, 8),
        _bound(parent, 32),
        _bound(attrs, BPATTR_SIZE),
        _disjoint(out, 8, parent, 32),
        _disjoint(out, 8, attrs, BPATTR_SIZE),
        z3.Or(_PID_TAIL_RC == bv64(MAKO_OK), _PID_TAIL_RC == bv64(MAKO_ERR_BOUNDS)),
    ])


def _pid_call(st, target, obls):
    if target == "mako_sha256_init":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "pid_init")
        clobber_caller_saved(st, "pid_init_clob")
        return True
    if target == "mako_pattr_hash_head":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "pid_hh_ctx")
        check_mem_access(st, st.regs[1], 32, False, obls, "pid_hh_par")
        check_mem_access(st, st.regs[2], BPATTR_SIZE, False, obls, "pid_hh_att")
        clobber_caller_saved(st, "pid_hh_clob")
        return True
    if target == "mako_pattr_hash_tail":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "pid_ht_ctx")
        check_mem_access(st, st.regs[1], BPATTR_SIZE, False, obls, "pid_ht_att")
        clobber_caller_saved(st, "pid_ht_clob")
        st.regs[0] = _PID_TAIL_RC
        return True
    if target == "mako_sha256_final":
        check_mem_access(st, st.regs[0], SHA256_CTX_SIZE, True, obls, "pid_fin_ctx")
        check_mem_access(st, st.regs[1], 32, True, obls, "pid_fin_dig")
        st.mem = store_le(st.mem, st.regs[1], _PID_DIG0, 8)
        clobber_caller_saved(st, "pid_fin_clob")
        return True
    return False


def _pid_post(e, x):
    out, ver = e.regs[0], e.regs[3]
    expected_word = z3.Concat(z3.Extract(63, 8, _PID_DIG0), z3.Extract(7, 0, ver))
    return z3.If(
        _PID_TAIL_RC == bv64(MAKO_OK),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out, 8) == expected_word,
        ),
        x.regs[0] == _PID_TAIL_RC,
    )


register_spec(ProofSpec(
    name="mako_pattr_payload_id",
    setup=_pid_setup,
    call_handler=_pid_call,
    postcond=_pid_post,
))


# ---------------------------------------------------------------------------
# 6. mako_pattr_id_to_u64(const u8 id[8]) -> u64
# ---------------------------------------------------------------------------
def _id2u_setup(st):
    p = st.regs[0]
    _add_region(st, "id", p, 8, writable=False)
    st.path_conds.append(_bound(p, 8))


def _id2u_post(e, x):
    return x.regs[0] == _rev64(load_le(e.mem, e.regs[0], 8))


register_spec(ProofSpec(
    name="mako_pattr_id_to_u64",
    setup=_id2u_setup,
    postcond=_id2u_post,
))


# ---------------------------------------------------------------------------
# 7. mako_pattr_encode_eip1559_params(u8 dst[9], const u8 eip1559[8], u64 denom, u64 elast)
# ---------------------------------------------------------------------------
def _e1559_setup(st):
    dst, src = st.regs[0], st.regs[1]
    _add_region(st, "dst", dst, 9, writable=True)
    _add_region(st, "src", src, 8, writable=False)
    st.path_conds.extend([
        _bound(dst, 9),
        _bound(src, 8),
        _disjoint(dst, 9, src, 8),
    ])


def _e1559_post(e, x):
    dst, src, denom, elast = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    raw = load_le(e.mem, src, 8)
    ovf = z3.Or(
        z3.LShR(denom, bv64(32)) != bv64(0),
        z3.LShR(elast, bv64(32)) != bv64(0),
    )
    be_d = _rev32(z3.Extract(31, 0, denom))
    be_e = _rev32(z3.Extract(31, 0, elast))
    return z3.If(
        raw != bv64(0),
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, dst + bv64(1), 8) == raw),
        z3.If(
            ovf,
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, dst + bv64(1), 4) == be_d,
                load_le(x.mem, dst + bv64(5), 4) == be_e,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_pattr_encode_eip1559_params",
    setup=_e1559_setup,
    postcond=_e1559_post,
))


# ---------------------------------------------------------------------------
# 8. mako_pattr_holocene_extra_data(u8 dst[9], const MakoPayloadAttrs *a, u64 d, u64 el)
# ---------------------------------------------------------------------------
_HOL_ENC_RC = z3.BitVec("pattr_hol_enc_rc", 64)


def _hol_setup(st):
    dst, attrs = st.regs[0], st.regs[1]
    _add_region(st, "dst", dst, 9, writable=True)
    _add_region(st, "attrs", attrs, BPATTR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(dst, 9),
        _bound(attrs, BPATTR_SIZE),
        _disjoint(dst, 9, attrs, BPATTR_SIZE),
        z3.Or(_HOL_ENC_RC == bv64(MAKO_OK), _HOL_ENC_RC == bv64(MAKO_ERR_OVERFLOW)),
    ])


def _hol_call(st, target, obls):
    if target == "mako_pattr_encode_eip1559_params":
        check_mem_access(st, st.regs[0], 9, True, obls, "hol_dst")
        check_mem_access(st, st.regs[1], 8, False, obls, "hol_src")
        clobber_caller_saved(st, "hol_clob")
        st.regs[0] = _HOL_ENC_RC
        return True
    return False


def _hol_post(e, x):
    dst, attrs = e.regs[0], e.regs[1]
    flags = load_le(e.mem, attrs + bv64(BPATTR_FLAGS), 8)
    has_min = (flags & bv64(BPATTR_F_HAS_MIN_BF)) != bv64(0)
    has_1559 = (flags & bv64(BPATTR_F_HAS_EIP1559)) != bv64(0)
    return z3.If(
        z3.Or(has_min, z3.Not(has_1559)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            load_le(x.mem, dst, 1) == z3.BitVecVal(0, 8),
            x.regs[0] == z3.If(_HOL_ENC_RC == bv64(MAKO_OK), bv64(9), _HOL_ENC_RC),
        ),
    )


register_spec(ProofSpec(
    name="mako_pattr_holocene_extra_data",
    setup=_hol_setup,
    call_handler=_hol_call,
    postcond=_hol_post,
))


# ---------------------------------------------------------------------------
# 9. mako_pattr_jovian_extra_data(u8 dst[17], const MakoPayloadAttrs *a, u64 d, u64 el)
# ---------------------------------------------------------------------------
_JOV_ENC_RC = z3.BitVec("pattr_jov_enc_rc", 64)


def _jov_setup(st):
    dst, attrs = st.regs[0], st.regs[1]
    _add_region(st, "dst", dst, 17, writable=True)
    _add_region(st, "attrs", attrs, BPATTR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(dst, 17),
        _bound(attrs, BPATTR_SIZE),
        _disjoint(dst, 17, attrs, BPATTR_SIZE),
        z3.Or(_JOV_ENC_RC == bv64(MAKO_OK), _JOV_ENC_RC == bv64(MAKO_ERR_OVERFLOW)),
    ])


def _jov_call(st, target, obls):
    if target == "mako_pattr_encode_eip1559_params":
        check_mem_access(st, st.regs[0], 9, True, obls, "jov_dst")
        check_mem_access(st, st.regs[1], 8, False, obls, "jov_src")
        clobber_caller_saved(st, "jov_clob")
        st.regs[0] = _JOV_ENC_RC
        return True
    return False


def _jov_post(e, x):
    dst, attrs = e.regs[0], e.regs[1]
    flags = load_le(e.mem, attrs + bv64(BPATTR_FLAGS), 8)
    min_bf = load_le(e.mem, attrs + bv64(BPATTR_MIN_BASE_FEE), 8)
    has_min = (flags & bv64(BPATTR_F_HAS_MIN_BF)) != bv64(0)
    has_1559 = (flags & bv64(BPATTR_F_HAS_EIP1559)) != bv64(0)
    return z3.If(
        z3.Or(z3.Not(has_min), z3.Not(has_1559)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            _JOV_ENC_RC == bv64(MAKO_OK),
            z3.And(
                x.regs[0] == bv64(17),
                load_le(x.mem, dst, 1) == z3.BitVecVal(1, 8),
                load_le(x.mem, dst + bv64(9), 8) == _rev64(min_bf),
            ),
            x.regs[0] == _JOV_ENC_RC,
        ),
    )


register_spec(ProofSpec(
    name="mako_pattr_jovian_extra_data",
    setup=_jov_setup,
    call_handler=_jov_call,
    postcond=_jov_post,
))


# ---------------------------------------------------------------------------
# 10. mako_payload_hash_from_ssz(u8 out[32], const u8 *ssz, u64 len)
# ---------------------------------------------------------------------------
def _phssz_setup(st):
    out, src, ln = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "out", out, 32, writable=True)
    _add_region(st, "src", src, ln, writable=False)
    st.path_conds.extend([
        _bound(out, 32),
        _bound(src, ln),
        z3.ULE(ln, bv64(MAX_DECOMP)),
    ])


def _phssz_call(st, target, obls):
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obls, "phssz_out")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        src_reg = st.regions[1]
        obls.append((
            "phssz_forward",
            z3.Implies(pcond, z3.And(st.regs[1] == src_reg.base, st.regs[2] == src_reg.length)),
        ))
        clobber_caller_saved(st, "phssz_clob")
        return True
    return False


register_spec(ProofSpec(
    name="mako_payload_hash_from_ssz",
    setup=_phssz_setup,
    call_handler=_phssz_call,
    postcond=lambda _e, _x: z3.BoolVal(True),
))


# ---------------------------------------------------------------------------
# 11. mako_payload_hash_sig_msg(u8 out[32], const u8 payload_hash[32], u64 chain_id)
# ---------------------------------------------------------------------------
def _phsig_setup(st):
    out, ph = st.regs[0], st.regs[1]
    _add_region(st, "out", out, 32, writable=True)
    _add_region(st, "ph", ph, 32, writable=False)
    st.path_conds.extend([
        _bound(out, 32),
        _bound(ph, 32),
        _disjoint(out, 32, ph, 32),
    ])


def _phsig_call(st, target, obls):
    if target == "mako_keccak256":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        check_mem_access(st, st.regs[0], 32, True, obls, "phsig_out")
        check_mem_access(st, st.regs[1], 96, False, obls, "phsig_in")
        obls.append(("phsig_len96", z3.Implies(pcond, st.regs[2] == bv64(96))))
        clobber_caller_saved(st, "phsig_clob")
        return True
    return False


def _phsig_post(e, x):
    ph, cid = e.regs[1], e.regs[2]
    buf = e.sp - bv64(96)
    return z3.And(
        load_le(x.mem, buf + bv64(0), 8) == bv64(0),
        load_le(x.mem, buf + bv64(8), 8) == bv64(0),
        load_le(x.mem, buf + bv64(16), 8) == bv64(0),
        load_le(x.mem, buf + bv64(24), 8) == bv64(0),
        load_le(x.mem, buf + bv64(32), 8) == bv64(0),
        load_le(x.mem, buf + bv64(40), 8) == bv64(0),
        load_le(x.mem, buf + bv64(48), 8) == bv64(0),
        load_le(x.mem, buf + bv64(56), 8) == _rev64(cid),
        load_le(x.mem, buf + bv64(64), 8) == load_le(e.mem, ph + bv64(0), 8),
        load_le(x.mem, buf + bv64(72), 8) == load_le(e.mem, ph + bv64(8), 8),
        load_le(x.mem, buf + bv64(80), 8) == load_le(e.mem, ph + bv64(16), 8),
        load_le(x.mem, buf + bv64(88), 8) == load_le(e.mem, ph + bv64(24), 8),
    )


register_spec(ProofSpec(
    name="mako_payload_hash_sig_msg",
    setup=_phsig_setup,
    call_handler=_phsig_call,
    postcond=_phsig_post,
))


# ---------------------------------------------------------------------------
# 12. mako_payload_validate_base_bounds(ver, txs, wds, blobs, reqs, decomp) -> i64
# ---------------------------------------------------------------------------
def _pvb_post(e, x):
    ver, txs, wds, blobs, reqs, decomp = [e.regs[i] for i in range(6)]
    bad_ver = z3.Or(ver == bv64(0), z3.UGT(ver, bv64(5)))
    bad_bnd = z3.Or(z3.UGT(txs, bv64(MAX_TXS)), z3.UGT(decomp, bv64(MAX_DECOMP)))
    bad_l2 = z3.Or(
        z3.And(z3.UGE(ver, bv64(2)), wds != bv64(0)),
        z3.And(z3.UGE(ver, bv64(3)), blobs != bv64(0)),
        z3.And(z3.UGE(ver, bv64(4)), reqs != bv64(0)),
    )
    expected = z3.If(
        bad_ver,
        bv64(MAKO_ERR_INVALID),
        z3.If(
            bad_bnd,
            bv64(MAKO_ERR_BOUNDS),
            z3.If(bad_l2, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
        ),
    )
    return x.regs[0] == expected


register_spec(ProofSpec(
    name="mako_payload_validate_base_bounds",
    postcond=_pvb_post,
))


# ---------------------------------------------------------------------------
# 13. mako_payload_tx_is_blob(const u8 *tx, u64 len) -> i64
# ---------------------------------------------------------------------------
def _ptb_setup(st):
    tx, ln = st.regs[0], st.regs[1]
    _add_region(st, "tx", tx, ln, writable=False)
    st.path_conds.extend([_bound(tx, ln), z3.ULE(ln, bv64(MAX_DECOMP))])


def _ptb_post(e, x):
    tx, ln = e.regs[0], e.regs[1]
    is_bad = z3.Or(ln == bv64(0), load_le(e.mem, tx, 1) == z3.BitVecVal(3, 8))
    return x.regs[0] == z3.If(is_bad, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK))


register_spec(ProofSpec(
    name="mako_payload_tx_is_blob",
    setup=_ptb_setup,
    postcond=_ptb_post,
))


# ---------------------------------------------------------------------------
# 14. mako_payload_check_no_blob_txs(const Slice *txs, u64 count) -> i64
# ---------------------------------------------------------------------------
_PNB_ONE = z3.BitVec("pnb_one_rc", 64)


def _pnb_setup(st):
    txs, cnt = st.regs[0], st.regs[1]
    arr_sz = cnt << bv64(4)
    _add_region(st, "txs", txs, arr_sz, writable=False)
    st.path_conds.extend([
        z3.Implies(z3.ULE(cnt, bv64(MAX_TXS)), _bound(txs, arr_sz)),
        z3.Or(_PNB_ONE == bv64(MAKO_OK), _PNB_ONE == bv64(MAKO_ERR_INVALID)),
    ])


def _pnb_call(st, target, obls):
    if target == "mako_payload_tx_is_blob":
        clobber_caller_saved(st, "pnb_clob")
        st.regs[0] = _PNB_ONE
        return True
    return False


def _pnb_inv(e, st):
    txs, cnt = e.regs[0], e.regs[1]
    sp = st.sp
    cur, rem = st.regs[19], st.regs[20]
    return z3.And(
        sp == e.sp - bv64(32),
        z3.ULE(cnt, bv64(MAX_TXS)),
        z3.ULE(rem, cnt),
        cur == txs + ((cnt - rem) << bv64(4)),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
    )


def _pnb_var(_e, st):
    return st.regs[20]


def _pnb_post(e, x):
    cnt = e.regs[1]
    return z3.If(
        z3.UGT(cnt, bv64(MAX_TXS)),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.If(
            cnt == bv64(0),
            x.regs[0] == bv64(MAKO_OK),
            z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_INVALID)),
        ),
    )


register_spec(ProofSpec(
    name="mako_payload_check_no_blob_txs",
    setup=_pnb_setup,
    call_handler=_pnb_call,
    loops=[LoopInvariant(
        label=".Lpnb_loop",
        invariant=_pnb_inv,
        variant=_pnb_var,
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20),
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=_pnb_post,
))
