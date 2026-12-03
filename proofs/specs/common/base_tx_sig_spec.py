"""Formal verification specs for src/common/consensus/base_tx_sig.S.

Proves all 12 functions covering EIP-7702 delegation indicators, EIP-8430
BaseTx (0x79) timestamp normalization & validity-window validation, K1 auth
shape validation, static admission checks, AccountChange::Delegation RLP codec,
and streaming Keccak-256 domain digests (0x7900 / 0x7901 / 0x7902).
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
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_RLP_SYNTAX = (1 << 64) - 5

DELEG_SIZE = 23
TS_MS_THRESHOLD = 100_000_000_000
NONCE_FREE_WINDOW_MS = 20_000
BTXWIN_SIZE = 64
BTXWIN_NONCE_KEY = 0
BTXWIN_NONCE_SEQ = 32
BTXWIN_VALID_AFTER = 40
BTXWIN_VALID_BEFORE = 48

TS_OK = 0
TS_NF_MALFORMED = 1
TS_NOT_YET_VALID = 2
TS_NF_EXPIRED = 3
TS_NF_TOO_FAR = 4
TS_EXPIRED = 5

PAYER_NONE = 0
PAYER_OPEN = 1
PAYER_NAMED = 2


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


def _load_u256(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    w0 = load_le(mem, addr, 8)
    w1 = load_le(mem, addr + bv64(8), 8)
    w2 = load_le(mem, addr + bv64(16), 8)
    w3 = load_le(mem, addr + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


# -- 1. mako_deleg_encode --


def _de_setup(st):
    out_p, tgt_p = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("out23", out_p, bv64(DELEG_SIZE), writable=True))
    st.regions.append(MemRegion("target20", tgt_p, bv64(20), writable=False))
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(tgt_p, bv64(0x10000)),
            z3.ULT(tgt_p, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _de_post(e, x):
    out_p, tgt_p = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, out_p, 1) == z3.BitVecVal(0xEF, 8),
        load_le(x.mem, out_p + bv64(1), 1) == z3.BitVecVal(0x01, 8),
        load_le(x.mem, out_p + bv64(2), 1) == z3.BitVecVal(0x00, 8),
        load_le(x.mem, out_p + bv64(3), 8) == load_le(e.mem, tgt_p, 8),
        load_le(x.mem, out_p + bv64(11), 8) == load_le(e.mem, tgt_p + bv64(8), 8),
        load_le(x.mem, out_p + bv64(19), 4) == load_le(e.mem, tgt_p + bv64(16), 4),
    )


register_spec(ProofSpec(name="mako_deleg_encode", setup=_de_setup, postcond=_de_post))


# -- 2. mako_deleg_decode --


def _dd_setup(st):
    out_p, code_p, code_len = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out20", out_p, bv64(20), writable=True))
    st.regions.append(MemRegion("code", code_p, code_len, writable=False))
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(code_p, bv64(0x10000)),
            z3.ULT(code_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(code_len, bv64(0x10000000)),
        ]
    )


def _dd_post(e, x):
    out_p, code_p, code_len = e.regs[0], e.regs[1], e.regs[2]
    pfx_ok = z3.And(
        code_len == bv64(DELEG_SIZE),
        load_le(e.mem, code_p, 1) == z3.BitVecVal(0xEF, 8),
        load_le(e.mem, code_p + bv64(1), 1) == z3.BitVecVal(0x01, 8),
        load_le(e.mem, code_p + bv64(2), 1) == z3.BitVecVal(0x00, 8),
    )
    ok_res = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, out_p, 8) == load_le(e.mem, code_p + bv64(3), 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, code_p + bv64(11), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, code_p + bv64(19), 4),
    )
    return z3.If(pfx_ok, ok_res, x.regs[0] == bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(name="mako_deleg_decode", setup=_dd_setup, postcond=_dd_post))


# -- 3. mako_btx_normalize_ts_ms --


def _nts_post(e, x):
    v = e.regs[0]
    exp = z3.If(z3.ULT(v, bv64(TS_MS_THRESHOLD)), v * bv64(1000), v)
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_btx_normalize_ts_ms", setup=lambda st: None, postcond=_nts_post)
)


# -- 4. mako_btx_is_nonce_free --


def _inf_setup(st):
    k = st.regs[0]
    st.regions.append(MemRegion("nonce_key", k, bv64(32), writable=False))
    st.path_conds.extend([z3.UGT(k, bv64(0x10000)), z3.ULT(k, bv64(0x7FFF_FFFF_0000_0000))])


def _inf_post(e, x):
    k = _load_u256(e.mem, e.regs[0])
    return x.regs[0] == z3.If(k == z3.BitVecVal((1 << 256) - 1, 256), bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_btx_is_nonce_free", setup=_inf_setup, postcond=_inf_post))


# -- 5. mako_btx_is_expired_at --

UF_NORM = z3.Function("btx_norm_ts", z3.BitVecSort(64), z3.BitVecSort(64))
UF_NF = z3.Function("btx_is_nf", z3.BitVecSort(256), z3.BitVecSort(64))


def _win_setup(st):
    w = st.regs[0]
    st.regions.append(MemRegion("win", w, bv64(BTXWIN_SIZE), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(w, BTXWIN_SIZE, sp - bv64(256), 512),
        ]
    )


def _win_call(st, target, _obls):
    if target == "mako_btx_normalize_ts_ms":
        st.regs[0] = UF_NORM(st.regs[0])
        return True
    if target == "mako_btx_is_nonce_free":
        st.regs[0] = UF_NF(_load_u256(st.mem, st.regs[0]))
        return True
    return False


def _iea_post(e, x):
    w, now = e.regs[0], e.regs[1]
    vb = UF_NORM(load_le(e.mem, w + bv64(BTXWIN_VALID_BEFORE), 8))
    nf = UF_NF(_load_u256(e.mem, w + bv64(BTXWIN_NONCE_KEY))) != bv64(0)
    exp = z3.If(
        vb == bv64(0),
        bv64(0),
        z3.If(
            nf,
            z3.If(z3.UGE(now, vb), bv64(1), bv64(0)),
            z3.If(z3.UGT(now, vb), bv64(1), bv64(0)),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_btx_is_expired_at",
        setup=_win_setup,
        call_handler=_win_call,
        postcond=_iea_post,
    )
)


# -- 6. mako_btx_validate_timestamp --


def _vt_post(e, x):
    w, now = e.regs[0], e.regs[1]
    va = UF_NORM(load_le(e.mem, w + bv64(BTXWIN_VALID_AFTER), 8))
    vb = UF_NORM(load_le(e.mem, w + bv64(BTXWIN_VALID_BEFORE), 8))
    nseq = load_le(e.mem, w + bv64(BTXWIN_NONCE_SEQ), 8)
    nf = UF_NF(_load_u256(e.mem, w + bv64(BTXWIN_NONCE_KEY))) != bv64(0)

    s65 = z3.ZeroExt(1, now) + z3.ZeroExt(1, bv64(NONCE_FREE_WINDOW_MS))
    lim = z3.If(
        z3.Extract(64, 64, s65) == z3.BitVecVal(1, 1),
        bv64((1 << 64) - 1),
        now + bv64(NONCE_FREE_WINDOW_MS),
    )

    nf_res = z3.If(
        z3.Or(nseq != bv64(0), vb == bv64(0)),
        bv64(TS_NF_MALFORMED),
        z3.If(
            z3.And(va != bv64(0), z3.ULT(now, va)),
            bv64(TS_NOT_YET_VALID),
            z3.If(
                z3.UGE(now, vb),
                bv64(TS_NF_EXPIRED),
                z3.If(z3.UGT(vb, lim), bv64(TS_NF_TOO_FAR), bv64(TS_OK)),
            ),
        ),
    )
    nb_res = z3.If(
        z3.And(va != bv64(0), z3.ULT(now, va)),
        bv64(TS_NOT_YET_VALID),
        z3.If(z3.And(vb != bv64(0), z3.UGT(now, vb)), bv64(TS_EXPIRED), bv64(TS_OK)),
    )
    return x.regs[0] == z3.If(nf, nf_res, nb_res)


register_spec(
    ProofSpec(
        name="mako_btx_validate_timestamp",
        setup=_win_setup,
        call_handler=_win_call,
        postcond=_vt_post,
    )
)


# -- 7. mako_btx_is_named_k1 --


def _nk1_setup(st):
    p, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("auth", p, n, writable=False))
    st.path_conds.extend(
        [
            z3.UGT(p, bv64(0x10000)),
            z3.ULT(p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(n, bv64(0x10000000)),
        ]
    )


def _nk1_post(e, x):
    p, n = e.regs[0], e.regs[1]
    ok = z3.And(
        n == bv64(85),
        load_le(e.mem, p, 8) == bv64(0),
        load_le(e.mem, p + bv64(8), 8) == bv64(0),
        load_le(e.mem, p + bv64(16), 4) == z3.BitVecVal(0x01000000, 32),
    )
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_btx_is_named_k1", setup=_nk1_setup, postcond=_nk1_post))


# -- 8. mako_btx_validate_auth --

UF_NK1 = z3.Function("btx_nk1", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _va_call(st, target, _obls):
    if target != "mako_btx_is_named_k1":
        return False
    st.regs[0] = UF_NK1(st.regs[0], st.regs[1])
    return True


def _va_post(e, x):
    exp_s, sa, sl = e.regs[0], e.regs[1], e.regs[2]
    pm, pa, pl = e.regs[3], e.regs[4], e.regs[5]
    s_ok = z3.If(exp_s == bv64(0), sl == bv64(65), UF_NK1(sa, sl) != bv64(0))
    p_ok = z3.If(
        pm == bv64(PAYER_NONE),
        pl == bv64(0),
        z3.If(
            pm == bv64(PAYER_OPEN),
            pl == bv64(65),
            z3.If(pm == bv64(PAYER_NAMED), UF_NK1(pa, pl) != bv64(0), z3.BoolVal(False)),
        ),
    )
    return x.regs[0] == z3.If(z3.And(s_ok, p_ok), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(
        name="mako_btx_validate_auth",
        setup=lambda st: None,
        call_handler=_va_call,
        postcond=_va_post,
    )
)


# -- 9. mako_btx_validate_static --


def _vs_post(e, x):
    cid, lcid, mf, mp, gl, cp, ac = (e.regs[i] for i in range(7))
    ok = z3.And(
        cid == lcid,
        z3.UGE(mf, mp),
        gl != bv64(0),
        mf != bv64(0),
        z3.ULE(cp, bv64(1024)),
        z3.ULE(ac, bv64(1)),
    )
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(
    ProofSpec(name="mako_btx_validate_static", setup=lambda st: None, postcond=_vs_post)
)


# -- 10. mako_btx_acct_change_encode --


def _ace_setup(st):
    out_p, cap, tgt_p = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("out", out_p, cap, writable=True))
    st.regions.append(MemRegion("target20", tgt_p, bv64(20), writable=False))
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(tgt_p, bv64(0x10000)),
            z3.ULT(tgt_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cap, bv64(0x10000000)),
        ]
    )


def _ace_post(e, x):
    out_p, cap, tgt_p = e.regs[0], e.regs[1], e.regs[2]
    ok_res = z3.And(
        x.regs[0] == bv64(DELEG_SIZE),
        load_le(x.mem, out_p, 1) == z3.BitVecVal(0xD6, 8),
        load_le(x.mem, out_p + bv64(1), 1) == z3.BitVecVal(0x01, 8),
        load_le(x.mem, out_p + bv64(2), 1) == z3.BitVecVal(0x94, 8),
        load_le(x.mem, out_p + bv64(3), 8) == load_le(e.mem, tgt_p, 8),
        load_le(x.mem, out_p + bv64(11), 8) == load_le(e.mem, tgt_p + bv64(8), 8),
        load_le(x.mem, out_p + bv64(19), 4) == load_le(e.mem, tgt_p + bv64(16), 4),
    )
    return z3.If(z3.ULT(cap, bv64(DELEG_SIZE)), x.regs[0] == bv64(MAKO_ERR_BOUNDS), ok_res)


register_spec(ProofSpec(name="mako_btx_acct_change_encode", setup=_ace_setup, postcond=_ace_post))


# -- 11. mako_btx_acct_change_decode --


def _acd_post(e, x):
    out_p, in_p, in_len = e.regs[0], e.regs[1], e.regs[2]
    len_ok = in_len == bv64(DELEG_SIZE)
    b0_ok = load_le(e.mem, in_p, 1) == z3.BitVecVal(0xD6, 8)
    b1_ok = load_le(e.mem, in_p + bv64(1), 1) == z3.BitVecVal(0x01, 8)
    b2_ok = load_le(e.mem, in_p + bv64(2), 1) == z3.BitVecVal(0x94, 8)
    ok_res = z3.And(
        x.regs[0] == bv64(DELEG_SIZE),
        load_le(x.mem, out_p, 8) == load_le(e.mem, in_p + bv64(3), 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, in_p + bv64(11), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, in_p + bv64(19), 4),
    )
    return z3.If(
        z3.Not(z3.And(len_ok, b0_ok)),
        x.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        z3.If(
            z3.Not(b1_ok),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.If(b2_ok, ok_res, x.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX)),
        ),
    )


register_spec(ProofSpec(name="mako_btx_acct_change_decode", setup=_dd_setup, postcond=_acd_post))


# -- 12. mako_btx_domain_hash --

UF_LH_RC = z3.Function("dh_lh_rc", z3.BitVecSort(64), z3.BitVecSort(64))
UF_K_INIT = z3.BitVecVal(0x1111_2222_3333_4444, 64)
UF_K_UPD = z3.Function(
    "dh_k_upd", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_K_FIN = [
    z3.Function(f"dh_k_fin{i}", z3.BitVecSort(64), z3.BitVecSort(64)) for i in range(4)
]


def _dh_setup(st):
    out_p, f_p, f_len = st.regs[0], st.regs[2], st.regs[3]
    st.regions.append(MemRegion("out32", out_p, bv64(32), writable=True))
    st.regions.append(MemRegion("fields", f_p, f_len, writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out_p, bv64(0x10000)),
            z3.ULT(out_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(f_p, bv64(0x10000)),
            z3.ULT(f_p, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(f_len, bv64(0x10000000)),
            _disjoint(out_p, 32, sp - bv64(320), 640),
        ]
    )


def _dh_call(st, target, _obls):
    if target == "mako_rlp_encode_list_header":
        rc = UF_LH_RC(st.regs[2])
        st.path_conds.append(z3.Or(z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(9))), rc < bv64(0)))
        st.regs[0] = rc
        return True
    if target == "mako_keccak_init":
        st.mem = store_le(st.mem, st.regs[0], UF_K_INIT, 8)
        return True
    if target == "mako_keccak_update":
        cur = load_le(st.mem, st.regs[0], 8)
        st.mem = store_le(st.mem, st.regs[0], UF_K_UPD(cur, st.regs[1], st.regs[2]), 8)
        return True
    if target == "mako_keccak_final":
        cur = load_le(st.mem, st.regs[0], 8)
        dst = st.regs[1]
        for i in range(4):
            st.mem = store_le(st.mem, dst + bv64(i * 8), UF_K_FIN[i](cur), 8)
        return True
    return False


def _dh_post(e, x):
    out_p, dom, f_p, f_len = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    rc = UF_LH_RC(f_len)
    s1 = UF_K_UPD(UF_K_INIT, e.sp - bv64(240), rc + bv64(2))
    s2 = UF_K_UPD(s1, f_p, f_len)
    ok_res = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, out_p, 8) == UF_K_FIN[0](s2),
        load_le(x.mem, out_p + bv64(8), 8) == UF_K_FIN[1](s2),
        load_le(x.mem, out_p + bv64(16), 8) == UF_K_FIN[2](s2),
        load_le(x.mem, out_p + bv64(24), 8) == UF_K_FIN[3](s2),
    )
    return z3.If(
        z3.UGT(dom, bv64(2)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(rc < bv64(0), x.regs[0] == rc, ok_res),
    )


register_spec(
    ProofSpec(
        name="mako_btx_domain_hash",
        stack_limit=320,
        setup=_dh_setup,
        call_handler=_dh_call,
        postcond=_dh_post,
    )
)
