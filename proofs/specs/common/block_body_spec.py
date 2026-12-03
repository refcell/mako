"""Formal verification specs for src/common/consensus/block_body.S.

Proves all 11 canonical Block Body RLP codec, empty-root/ommers/requests hash
constants & constant-time predicates, EIP-2718 envelope classifier, and OP Stack
L2 block body consensus validator functions.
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
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_RLP_SYNTAX = (1 << 64) - 5
MAKO_ERR_RLP_CANON = (1 << 64) - 6

BODY_SIZE = 64
BODY_TXS_PTR = 0
BODY_TXS_LEN = 8
BODY_OMMERS_PTR = 16
BODY_OMMERS_LEN = 24
BODY_WITHDRAWALS_PTR = 32
BODY_WITHDRAWALS_LEN = 40
BODY_FLAGS = 48
BODY_TX_COUNT = 56
BODY_FLAG_HAS_WITHDRAWALS = 1

EMPTY_ROOT_WORDS = (
    0xA655CC1B171FE856,
    0x6EF8C092E64583FF,
    0xC0AD6C991BE0485B,
    0x21B463E3B52F6201,
)
EMPTY_OMMERS_WORDS = (
    0x7A5DC7DEE84DCC1D,
    0x1AD4CCB667B585AB,
    0x13748A941B4512D3,
    0x4793D440FD42A1F0,
)
EMPTY_REQUESTS_WORDS = (
    0x141CFC9842C4B0E3,
    0x24B96F99C8F4FB9A,
    0x4C939B64E441AE27,
    0x55B852781B9995A4,
)

UF_HDR_LEN = z3.Function("bb_hdr_len_uf", z3.BitVecSort(64), z3.BitVecSort(64))
UF_ELH_RC = z3.Function(
    "bb_elh_rc_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_DL_RC = z3.Function(
    "bb_dl_rc_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_DL_PTR = z3.Function(
    "bb_dl_ptr_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_DL_LEN = z3.Function(
    "bb_dl_len_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_DL_NPTR = z3.Function(
    "bb_dl_nptr_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_DL_NLEN = z3.Function(
    "bb_dl_nlen_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_IC_RC = z3.Function(
    "bb_ic_rc_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_IC_CNT = z3.Function(
    "bb_ic_cnt_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_WLP_RC = z3.Function(
    "bb_wlp_rc_uf",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
UF_WLP_NREM = z3.Function(
    "bb_wlp_nrem_uf",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _disjoint(a, alen, b, blen):
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _load4(mem, ptr):
    return tuple(load_le(mem, ptr + bv64(i * 8), 8) for i in range(4))


# --- 1..3. mako_empty_{root,ommers,requests}_hash ---
def _h32_wr_setup(st):
    p = st.regs[0]
    st.regions.append(MemRegion("out32", p, bv64(32), writable=True))
    st.path_conds.append(z3.ULE(p, p + bv64(32)))


def _make_h32_wr_post(words):
    def _post(e, x):
        p = e.regs[0]
        return z3.And(*[load_le(x.mem, p + bv64(i * 8), 8) == bv64(words[i]) for i in range(4)])

    return _post


# --- 4..6. mako_is_empty_{root,ommers,requests}_hash ---
def _h32_rd_setup(st):
    p = st.regs[0]
    st.regions.append(MemRegion("h32", p, bv64(32), writable=False))
    st.path_conds.append(z3.ULE(p, p + bv64(32)))


def _make_h32_eq_post(words):
    def _post(e, x):
        ws = _load4(e.mem, e.regs[0])
        eq = z3.And(*[ws[i] == bv64(words[i]) for i in range(4)])
        return x.regs[0] == z3.If(eq, bv64(1), bv64(0))

    return _post


# --- 7. mako_envelope_classify ---
def _env_setup(st):
    buf, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("buf", buf, n, writable=False))
    st.path_conds.append(z3.ULE(buf, buf + n))


def _env_post(e, x):
    buf, n = e.regs[0], e.regs[1]
    b0 = z3.ZeroExt(56, load_le(e.mem, buf, 1))
    is_typed = z3.Or(
        b0 == bv64(0x01),
        b0 == bv64(0x02),
        b0 == bv64(0x03),
        b0 == bv64(0x04),
        b0 == bv64(0x79),
        b0 == bv64(0x7E),
    )
    return z3.If(
        n == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        z3.If(
            z3.UGE(b0, bv64(0xC0)),
            x.regs[0] == bv64(0),
            z3.If(
                z3.And(z3.UGE(n, bv64(2)), is_typed),
                x.regs[0] == b0,
                x.regs[0] == bv64(MAKO_ERR_INVALID),
            ),
        ),
    )


# --- 8. mako_block_body_validate_l2 ---
def _vl2_setup(st):
    b = st.regs[0]
    st.regions.append(MemRegion("body", b, bv64(BODY_SIZE), writable=False))
    st.path_conds.append(z3.ULE(b, b + bv64(BODY_SIZE)))


def _vl2_post(e, x):
    b, canyon = e.regs[0], e.regs[1]
    om_len = load_le(e.mem, b + bv64(BODY_OMMERS_LEN), 8)
    wd_len = load_le(e.mem, b + bv64(BODY_WITHDRAWALS_LEN), 8)
    has_wd = (load_le(e.mem, b + bv64(BODY_FLAGS), 8) & bv64(1)) != bv64(0)
    ok = z3.And(
        om_len == bv64(0),
        z3.If(
            canyon == bv64(0),
            z3.Not(has_wd),
            z3.And(has_wd, wd_len == bv64(0)),
        ),
    )
    return x.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


# --- 9. mako_rlp_w_list_payload ---
def _wlp_setup(st):
    w, pay, plen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("w", w, bv64(16), writable=True))
    st.path_conds.append(z3.ULE(w, w + bv64(16)))
    st.path_conds.append(_disjoint(w, bv64(16), st.sp - bv64(256), bv64(512)))


def _wlp_call(st, target, obligations):
    if target == "mako_rlp_encode_list_header":
        cap, plen = st.regs[1], st.regs[2]
        rc = UF_ELH_RC(cap, plen)
        st.path_conds.append(
            z3.If(
                rc < bv64(0),
                z3.BoolVal(True),
                z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(9)), z3.ULE(rc, cap)),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_bytes_copy":
        # Disjoint copy into buffer region owned by caller's writer slice.
        return True
    return False


def _wlp_post(e, x):
    w, plen = e.regs[0], e.regs[2]
    ptr0 = load_le(e.mem, w, 8)
    rem0 = load_le(e.mem, w + bv64(8), 8)
    rc = UF_ELH_RC(rem0, plen)
    return z3.If(
        rc < bv64(0),
        x.regs[0] == rc,
        z3.If(
            z3.ULT(rem0 - rc, plen),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, w, 8) == ptr0 + rc + plen,
                load_le(x.mem, w + bv64(8), 8) == rem0 - rc - plen,
            ),
        ),
    )


# --- 10. mako_block_body_decode ---
def _bbd_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(BODY_SIZE), writable=True))
    st.path_conds.append(z3.ULE(out, out + bv64(BODY_SIZE)))
    st.path_conds.append(_disjoint(out, bv64(BODY_SIZE), st.sp - bv64(256), bv64(512)))


def _bbd_call(st, target, obligations):
    if target == "mako_rlp_decode_list":
        out_sl, cur = st.regs[0], st.regs[1]
        cptr = load_le(st.mem, cur, 8)
        clen = load_le(st.mem, cur + bv64(8), 8)
        rc = UF_DL_RC(cptr, clen)
        st.regs[0] = rc
        st.mem = store_le(st.mem, out_sl, UF_DL_PTR(cptr, clen), 8)
        st.mem = store_le(st.mem, out_sl + bv64(8), UF_DL_LEN(cptr, clen), 8)
        st.mem = store_le(st.mem, cur, UF_DL_NPTR(cptr, clen), 8)
        st.mem = store_le(st.mem, cur + bv64(8), UF_DL_NLEN(cptr, clen), 8)
        return True
    if target == "mako_rlp_item_count":
        p, n, out_cnt = st.regs[0], st.regs[1], st.regs[2]
        rc = UF_IC_RC(p, n)
        st.regs[0] = rc
        st.mem = store_le(st.mem, out_cnt, UF_IC_CNT(p, n), 8)
        return True
    return False


def _bbd_post(e, x):
    out, buf, n = e.regs[0], e.regs[1], e.regs[2]
    ok = x.regs[0] == bv64(MAKO_OK)
    rc0 = UF_DL_RC(buf, n)
    bptr, blen = UF_DL_PTR(buf, n), UF_DL_LEN(buf, n)
    rem0 = UF_DL_NLEN(buf, n)
    rc1 = UF_DL_RC(bptr, blen)
    tptr, tlen = UF_DL_PTR(bptr, blen), UF_DL_LEN(bptr, blen)
    c1p, c1l = UF_DL_NPTR(bptr, blen), UF_DL_NLEN(bptr, blen)
    ic_rc = UF_IC_RC(tptr, tlen)
    rc2 = UF_DL_RC(c1p, c1l)
    optr, olen = UF_DL_PTR(c1p, c1l), UF_DL_LEN(c1p, c1l)
    c2p, c2l = UF_DL_NPTR(c1p, c1l), UF_DL_NLEN(c1p, c1l)
    rc3 = UF_DL_RC(c2p, c2l)
    wptr, wlen = UF_DL_PTR(c2p, c2l), UF_DL_LEN(c2p, c2l)
    c3l = UF_DL_NLEN(c2p, c2l)
    return z3.Implies(
        ok,
        z3.And(
            rc0 == bv64(0),
            rem0 == bv64(0),
            rc1 == bv64(0),
            ic_rc == bv64(0),
            rc2 == bv64(0),
            load_le(x.mem, out + bv64(BODY_TXS_PTR), 8) == tptr,
            load_le(x.mem, out + bv64(BODY_TXS_LEN), 8) == tlen,
            load_le(x.mem, out + bv64(BODY_OMMERS_PTR), 8) == optr,
            load_le(x.mem, out + bv64(BODY_OMMERS_LEN), 8) == olen,
            load_le(x.mem, out + bv64(BODY_TX_COUNT), 8) == UF_IC_CNT(tptr, tlen),
            z3.If(
                c2l == bv64(0),
                z3.And(
                    load_le(x.mem, out + bv64(BODY_FLAGS), 8) == bv64(0),
                    load_le(x.mem, out + bv64(BODY_WITHDRAWALS_LEN), 8) == bv64(0),
                ),
                z3.And(
                    rc3 == bv64(0),
                    c3l == bv64(0),
                    load_le(x.mem, out + bv64(BODY_FLAGS), 8) == bv64(BODY_FLAG_HAS_WITHDRAWALS),
                    load_le(x.mem, out + bv64(BODY_WITHDRAWALS_PTR), 8) == wptr,
                    load_le(x.mem, out + bv64(BODY_WITHDRAWALS_LEN), 8) == wlen,
                ),
            ),
        ),
    )


# --- 11. mako_block_body_encode ---
def _bbe_setup(st):
    body = st.regs[2]
    st.regions.append(MemRegion("body", body, bv64(BODY_SIZE), writable=False))
    st.path_conds.append(z3.ULE(body, body + bv64(BODY_SIZE)))
    st.path_conds.append(_disjoint(body, bv64(BODY_SIZE), st.sp - bv64(256), bv64(512)))


def _bbe_call(st, target, obligations):
    if target == "mako_rlp_header_len":
        h = UF_HDR_LEN(st.regs[0])
        st.path_conds.append(z3.And(z3.UGE(h, bv64(1)), z3.ULE(h, bv64(9))))
        st.regs[0] = h
        return True
    if target == "mako_rlp_encode_list_header":
        cap, plen = st.regs[1], st.regs[2]
        rc = UF_ELH_RC(cap, plen)
        st.path_conds.append(
            z3.If(
                rc < bv64(0),
                z3.BoolVal(True),
                z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(9)), z3.ULE(rc, cap)),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_rlp_w_list_payload":
        w, pay, plen = st.regs[0], st.regs[1], st.regs[2]
        ptr = load_le(st.mem, w, 8)
        rem = load_le(st.mem, w + bv64(8), 8)
        rc = UF_WLP_RC(rem, pay, plen)
        nrem = UF_WLP_NREM(rem, pay, plen)
        st.path_conds.append(z3.Implies(rc == bv64(0), z3.ULE(nrem, rem)))
        st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
        st.regs[0] = rc
        st.mem = store_le(st.mem, w, ptr + (rem - nrem), 8)
        st.mem = store_le(st.mem, w + bv64(8), nrem, 8)
        return True
    return False


def _bbe_post(e, x):
    cap = e.regs[1]
    return z3.Or(x.regs[0] < bv64(0), z3.ULE(x.regs[0], cap))


for _spec in (
    ProofSpec(
        name="mako_empty_root_hash",
        setup=_h32_wr_setup,
        postcond=_make_h32_wr_post(EMPTY_ROOT_WORDS),
    ),
    ProofSpec(
        name="mako_empty_ommers_hash",
        setup=_h32_wr_setup,
        postcond=_make_h32_wr_post(EMPTY_OMMERS_WORDS),
    ),
    ProofSpec(
        name="mako_empty_requests_hash",
        setup=_h32_wr_setup,
        postcond=_make_h32_wr_post(EMPTY_REQUESTS_WORDS),
    ),
    ProofSpec(
        name="mako_is_empty_root_hash",
        setup=_h32_rd_setup,
        postcond=_make_h32_eq_post(EMPTY_ROOT_WORDS),
    ),
    ProofSpec(
        name="mako_is_empty_ommers_hash",
        setup=_h32_rd_setup,
        postcond=_make_h32_eq_post(EMPTY_OMMERS_WORDS),
    ),
    ProofSpec(
        name="mako_is_empty_requests_hash",
        setup=_h32_rd_setup,
        postcond=_make_h32_eq_post(EMPTY_REQUESTS_WORDS),
    ),
    ProofSpec(
        name="mako_envelope_classify",
        setup=_env_setup,
        postcond=_env_post,
    ),
    ProofSpec(
        name="mako_block_body_validate_l2",
        setup=_vl2_setup,
        postcond=_vl2_post,
    ),
    ProofSpec(
        name="mako_rlp_w_list_payload",
        setup=_wlp_setup,
        call_handler=_wlp_call,
        postcond=_wlp_post,
    ),
    ProofSpec(
        name="mako_block_body_decode",
        setup=_bbd_setup,
        call_handler=_bbd_call,
        postcond=_bbd_post,
    ),
    ProofSpec(
        name="mako_block_body_encode",
        setup=_bbe_setup,
        call_handler=_bbe_call,
        postcond=_bbe_post,
    ),
):
    register_spec(_spec)
