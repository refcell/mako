"""Formal Z3 specifications for src/common/consensus/base_tx_env.S (16 functions)."""

import z3

from aarch64_sem import check_mem_access as _raw_check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved as _raw_clobber,
    load_le,
    register_spec,
    store_le,
)

# Error codes (include/mako/errno.inc).
MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_RLP_SYNTAX = (1 << 64) - 5
MAKO_ERR_RLP_CANON = (1 << 64) - 6

# Layout constants (include/mako/layout.inc).
SLICE_PTR = 0
SLICE_LEN = 8
SLICE_SIZE = 16
ADDR_SIZE = 20
U256_SIZE = 32
B256_SIZE = 32

MAKO_TX_BASE_AA = 0x79
MAKO_DELEG_INDICATOR_SIZE = 23
MAKO_BTX_MAX_CALL_PHASES = 1024
MAKO_BTX_MAX_ACCT_CHANGES = 1
MAKO_BTX_K1_SIG_LEN = 65
MAKO_BTX_PAYER_NONE = 0
MAKO_BTX_PAYER_OPEN = 1
MAKO_BTX_PAYER_NAMED = 2
MAKO_BTX_DOMAIN_SENDER = 0
MAKO_BTX_DOMAIN_PAYER = 1
MAKO_BTX_DOMAIN_REPLAY = 2

BTX_SIZE = 288
BTX_CHAIN_ID = 0
BTX_NONCE_SEQ = 8
BTX_VALID_AFTER = 16
BTX_VALID_BEFORE = 24
BTX_GAS_LIMIT = 32
BTX_HAS_SENDER = 40
BTX_PAYER_MODE = 48
BTX_NONCE_KEY = 56
BTX_MAX_PRIO_LO = 88
BTX_MAX_PRIO_HI = 96
BTX_MAX_FEE_LO = 104
BTX_MAX_FEE_HI = 112
BTX_SENDER = 120
BTX_PAYER = 144
BTX_ACCT_CHANGES = 168
BTX_CALLS = 184
BTX_METADATA = 200
BTX_SENDER_AUTH = 216
BTX_PAYER_AUTH = 232
BTX_METERED_PAYLOAD = 248
BTX_CALL_PHASES = 264
BTX_ACCT_CHG_COUNT = 272
BTX_RESERVED = 280

MAKO_BTX_STATIC_OK = 0
MAKO_BTX_STATIC_CHAIN_ID = 1
MAKO_BTX_STATIC_TIP_GT_CAP = 2
MAKO_BTX_STATIC_ZERO_GAS = 3
MAKO_BTX_STATIC_ZERO_FEE = 4

MAKO_BTX_STRUCT_OK = 0
MAKO_BTX_STRUCT_TOO_MANY_PHASES = 1
MAKO_BTX_STRUCT_BAD_SENDER_AUTH = 2
MAKO_BTX_STRUCT_BAD_PAYER_AUTH = 3
MAKO_BTX_STRUCT_BAD_ACCT_CHANGE = 4

_LO = bv64(0x10000)
_HI = bv64(0x0000_7FFF_0000_0000)


def _add_region(st, name, base, size, writable=False):
    sz = bv64(size) if isinstance(size, int) else size
    st.regions.append(MemRegion(name, base, sz, writable=writable))


def _bound(ptr, size):
    sz = bv64(size) if isinstance(size, int) else size
    return z3.And(z3.UGE(ptr, _LO), z3.ULE(ptr + sz, _HI), z3.UGE(ptr + sz, ptr))


def _disjoint(a, asz, b, bsz):
    asb = bv64(asz) if isinstance(asz, int) else asz
    bsb = bv64(bsz) if isinstance(bsz, int) else bsz
    return z3.Or(z3.ULE(a + asb, b), z3.ULE(b + bsb, a))


def _bvp(prefix, pc):
    return z3.BitVec(f"{prefix}_{pc}", 64)


def check_mem_access(st, addr, size, writable, obls, tag="call"):
    if isinstance(size, int):
        _raw_check_mem_access(st, addr, size, writable, obls, tag)
        return
    sbase = st.stack_top - bv64(st.stack_limit)
    slim = bv64(st.stack_limit)
    allowed = [
        size == bv64(0),
        z3.And(z3.UGE(addr, sbase), z3.ULE(size, slim), z3.ULE(addr - sbase, slim - size)),
    ]
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(addr, reg.base),
                    z3.ULE(size, reg.length),
                    z3.ULE(addr - reg.base, reg.length - size),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    kind = "write" if writable else "read"
    obls.append((f"mem_{kind}_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def clobber_caller_saved(st, tag=None):
    _raw_clobber(st, tag if tag is not None else f"c_{st.pc}")


def _is_zero_addr20(mem, ptr):
    w0 = load_le(mem, ptr, 8)
    w1 = load_le(mem, ptr + bv64(8), 8)
    w2 = load_le(mem, ptr + bv64(16), 4)
    return (w0 | w1 | z3.ZeroExt(32, w2)) == bv64(0)


def _err_or_ok(v):
    return z3.Or(v == bv64(MAKO_OK), v < bv64(0))


# ---------------------------------------------------------------------------
# 1. mako_btx_w_u128(Slice *w, u64 lo, u64 hi) -> i64
# ---------------------------------------------------------------------------
_WU128_RC = z3.BitVec("btx_wu128_rc", 64)


def _wu_setup(st):
    w = st.regs[0]
    _add_region(st, "w", w, SLICE_SIZE, writable=True)
    st.path_conds.append(_bound(w, SLICE_SIZE))


def _wu_call(st, target, obls):
    if target == "mako_rlp_w_u256":
        w_ptr, u_ptr = st.regs[0], st.regs[1]
        check_mem_access(st, w_ptr, SLICE_SIZE, True, obls)
        check_mem_access(st, u_ptr, U256_SIZE, False, obls)
        w2 = load_le(st.mem, u_ptr + bv64(16), 8)
        w3 = load_le(st.mem, u_ptr + bv64(24), 8)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obls.append((
            "wu128_hi_limbs_zero",
            z3.Implies(pcond, z3.And(w2 == bv64(0), w3 == bv64(0))),
        ))
        clobber_caller_saved(st)
        st.regs[0] = _WU128_RC
        return True
    return False


def _wu_post(_e, x):
    return x.regs[0] == _WU128_RC


# ---------------------------------------------------------------------------
# 2. mako_btx_decode_u128(u64 *out_lo, u64 *out_hi, Slice *cur) -> i64
# ---------------------------------------------------------------------------
_DU128_RC = z3.BitVec("btx_du128_rc", 64)
_DU128_L0 = z3.BitVec("btx_du128_l0", 64)
_DU128_L1 = z3.BitVec("btx_du128_l1", 64)
_DU128_L2 = z3.BitVec("btx_du128_l2", 64)
_DU128_L3 = z3.BitVec("btx_du128_l3", 64)


def _du_setup(st):
    olo, ohi, cur = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "olo", olo, 8, writable=True)
    _add_region(st, "ohi", ohi, 8, writable=True)
    _add_region(st, "cur", cur, SLICE_SIZE, writable=True)
    st.path_conds.extend([
        _bound(olo, 8),
        _bound(ohi, 8),
        _bound(cur, SLICE_SIZE),
        _disjoint(olo, 8, ohi, 8),
        _disjoint(olo, 8, cur, SLICE_SIZE),
        _disjoint(ohi, 8, cur, SLICE_SIZE),
    ])


def _du_call(st, target, obls):
    if target == "mako_rlp_decode_u256":
        u_ptr, cur = st.regs[0], st.regs[1]
        check_mem_access(st, u_ptr, U256_SIZE, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        st.mem = store_le(st.mem, u_ptr, _DU128_L0, 8)
        st.mem = store_le(st.mem, u_ptr + bv64(8), _DU128_L1, 8)
        st.mem = store_le(st.mem, u_ptr + bv64(16), _DU128_L2, 8)
        st.mem = store_le(st.mem, u_ptr + bv64(24), _DU128_L3, 8)
        clobber_caller_saved(st)
        st.regs[0] = _DU128_RC
        return True
    return False


def _du_post(e, x):
    olo, ohi = e.regs[0], e.regs[1]
    fits = (_DU128_L2 | _DU128_L3) == bv64(0)
    return z3.If(
        _DU128_RC != bv64(0),
        x.regs[0] == _DU128_RC,
        z3.If(
            fits,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, olo, 8) == _DU128_L0,
                load_le(x.mem, ohi, 8) == _DU128_L1,
            ),
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        ),
    )


# ---------------------------------------------------------------------------
# 3. mako_btx_w_payer(Slice *w, u64 payer_mode, const u8 *payer20) -> i64
# ---------------------------------------------------------------------------
_WP_ADDR_RC = z3.BitVec("btx_wp_addr_rc", 64)
_WP_PTR = z3.BitVec("btx_wp_ptr", 64)
_WP_LEN = z3.BitVec("btx_wp_len", 64)


def _wp_setup(st):
    w, addr = st.regs[0], st.regs[2]
    st.mem = store_le(st.mem, w + bv64(SLICE_PTR), _WP_PTR, 8)
    st.mem = store_le(st.mem, w + bv64(SLICE_LEN), _WP_LEN, 8)
    _add_region(st, "w", w, SLICE_SIZE, writable=True)
    _add_region(st, "wbuf", _WP_PTR, _WP_LEN, writable=True)
    _add_region(st, "addr", addr, ADDR_SIZE, writable=False)
    st.path_conds.extend([
        _bound(w, SLICE_SIZE),
        _bound(_WP_PTR, _WP_LEN),
        _bound(addr, ADDR_SIZE),
        z3.ULE(_WP_LEN, bv64(1 << 20)),
        _disjoint(w, SLICE_SIZE, _WP_PTR, _WP_LEN),
        _disjoint(w, SLICE_SIZE, addr, ADDR_SIZE),
        _disjoint(_WP_PTR, _WP_LEN, addr, ADDR_SIZE),
    ])


def _wp_call(st, target, obls):
    if target == "mako_rlp_w_addr":
        w, addr = st.regs[0], st.regs[1]
        check_mem_access(st, w, SLICE_SIZE, True, obls)
        check_mem_access(st, addr, ADDR_SIZE, False, obls)
        clobber_caller_saved(st)
        st.regs[0] = _WP_ADDR_RC
        return True
    return False


def _wp_post(e, x):
    w, mode, addr = e.regs[0], e.regs[1], e.regs[2]
    is_zero = _is_zero_addr20(e.mem, addr)
    none_case = z3.If(
        _WP_LEN == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, _WP_PTR, 1) == z3.BitVecVal(0x80, 8),
            load_le(x.mem, w + bv64(SLICE_PTR), 8) == _WP_PTR + bv64(1),
            load_le(x.mem, w + bv64(SLICE_LEN), 8) == _WP_LEN - bv64(1),
        ),
    )
    open_case = z3.If(
        _WP_LEN == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, _WP_PTR, 1) == z3.BitVecVal(0x00, 8),
            load_le(x.mem, w + bv64(SLICE_PTR), 8) == _WP_PTR + bv64(1),
            load_le(x.mem, w + bv64(SLICE_LEN), 8) == _WP_LEN - bv64(1),
        ),
    )
    named_case = z3.If(
        is_zero,
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        x.regs[0] == _WP_ADDR_RC,
    )
    return z3.If(
        mode == bv64(MAKO_BTX_PAYER_NONE),
        none_case,
        z3.If(
            mode == bv64(MAKO_BTX_PAYER_OPEN),
            open_case,
            z3.If(
                mode == bv64(MAKO_BTX_PAYER_NAMED),
                named_case,
                x.regs[0] == bv64(MAKO_ERR_INVALID),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 4. mako_btx_decode_payer(u64 *out_mode, u8 *out_addr20, Slice *cur) -> i64
# ---------------------------------------------------------------------------
_DP_RC = z3.BitVec("btx_dp_rc", 64)
_DP_LEN = z3.BitVec("btx_dp_len", 64)
_DP_CPTR = z3.BitVec("btx_dp_cptr", 64)
_DP_CLEN = z3.BitVec("btx_dp_clen", 64)


def _dp_setup(st):
    omode, oaddr, cur = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "omode", omode, 8, writable=True)
    _add_region(st, "oaddr", oaddr, ADDR_SIZE, writable=True)
    _add_region(st, "cur", cur, SLICE_SIZE, writable=True)
    _add_region(st, "cbuf", _DP_CPTR, _DP_CLEN, writable=False)
    st.path_conds.extend([
        _bound(omode, 8),
        _bound(oaddr, ADDR_SIZE),
        _bound(cur, SLICE_SIZE),
        _bound(_DP_CPTR, _DP_CLEN),
        z3.ULE(_DP_CLEN, bv64(1 << 20)),
        _disjoint(omode, 8, oaddr, ADDR_SIZE),
        _disjoint(omode, 8, cur, SLICE_SIZE),
        _disjoint(omode, 8, _DP_CPTR, _DP_CLEN),
        _disjoint(oaddr, ADDR_SIZE, cur, SLICE_SIZE),
        _disjoint(oaddr, ADDR_SIZE, _DP_CPTR, _DP_CLEN),
        _disjoint(cur, SLICE_SIZE, _DP_CPTR, _DP_CLEN),
    ])


def _dp_call(st, target, obls):
    if target == "mako_rlp_decode_bytes":
        out_sl, cur = st.regs[0], st.regs[1]
        check_mem_access(st, out_sl, SLICE_SIZE, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        st.path_conds.append(z3.Implies(_DP_RC == bv64(0), z3.ULE(_DP_LEN, _DP_CLEN)))
        st.mem = store_le(st.mem, out_sl + bv64(SLICE_PTR), _DP_CPTR, 8)
        st.mem = store_le(st.mem, out_sl + bv64(SLICE_LEN), _DP_LEN, 8)
        clobber_caller_saved(st)
        st.regs[0] = _DP_RC
        return True
    return False


def _dp_post(e, x):
    omode, oaddr = e.regs[0], e.regs[1]
    b0 = load_le(e.mem, _DP_CPTR, 1)
    is_zero = _is_zero_addr20(e.mem, _DP_CPTR)
    zeroed = _is_zero_addr20(x.mem, oaddr)
    copied = z3.And(
        load_le(x.mem, oaddr, 8) == load_le(e.mem, _DP_CPTR, 8),
        load_le(x.mem, oaddr + bv64(8), 8) == load_le(e.mem, _DP_CPTR + bv64(8), 8),
        load_le(x.mem, oaddr + bv64(16), 4) == load_le(e.mem, _DP_CPTR + bv64(16), 4),
    )
    ok_none = z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, omode, 8) == bv64(MAKO_BTX_PAYER_NONE),
        zeroed,
    )
    ok_open = z3.If(
        b0 == z3.BitVecVal(0, 8),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, omode, 8) == bv64(MAKO_BTX_PAYER_OPEN),
            zeroed,
        ),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )
    ok_named = z3.If(
        is_zero,
        x.regs[0] == bv64(MAKO_ERR_RLP_CANON),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, omode, 8) == bv64(MAKO_BTX_PAYER_NAMED),
            copied,
        ),
    )
    return z3.If(
        _DP_RC != bv64(0),
        x.regs[0] == _DP_RC,
        z3.If(
            _DP_LEN == bv64(0),
            ok_none,
            z3.If(
                _DP_LEN == bv64(1),
                ok_open,
                z3.If(_DP_LEN == bv64(ADDR_SIZE), ok_named, x.regs[0] == bv64(MAKO_ERR_INVALID)),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 5. mako_btx_validate_acct_changes(const u8 *pay, u64 len) -> count(0..1)|err
# ---------------------------------------------------------------------------
_VAC_RC = z3.BitVec("btx_vac_rc", 64)


def _vac_setup(st):
    p, n = st.regs[0], st.regs[1]
    _add_region(st, "buf", p, n, writable=False)
    st.path_conds.extend([_bound(p, n), z3.ULE(n, bv64(1 << 20))])


def _vac_call(st, target, obls):
    if target == "mako_btx_acct_change_decode":
        out_t, inp, inlen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_t, ADDR_SIZE, True, obls)
        check_mem_access(st, inp, inlen, False, obls)
        st.path_conds.append(_err_or_ok(_VAC_RC))
        clobber_caller_saved(st)
        st.regs[0] = _VAC_RC
        return True
    return False


def _vac_post(e, x):
    n = e.regs[1]
    return z3.If(
        n == bv64(0),
        x.regs[0] == bv64(0),
        z3.If(
            _VAC_RC < bv64(0),
            x.regs[0] == _VAC_RC,
            z3.If(
                n == bv64(MAKO_DELEG_INDICATOR_SIZE),
                x.regs[0] == bv64(1),
                x.regs[0] == bv64(MAKO_ERR_INVALID),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 6. mako_btx_validate_calls_phase(const u8 *ptr, u64 len) -> i64
# ---------------------------------------------------------------------------
_VCP_RC = z3.BitVec("btx_vcp_rc", 64)
_VCP_CONS = z3.BitVec("btx_vcp_cons", 64)


def _vcp_setup(st):
    p, n = st.regs[0], st.regs[1]
    _add_region(st, "buf", p, n, writable=False)
    st.path_conds.extend([_bound(p, n), z3.ULE(n, bv64(1 << 20))])


def _vcp_call(st, target, obls):
    if target == "mako_btx_call_decode":
        out_c, cur = st.regs[0], st.regs[1]
        check_mem_access(st, out_c, 72, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        cptr = load_le(st.mem, cur + bv64(SLICE_PTR), 8)
        clen = load_le(st.mem, cur + bv64(SLICE_LEN), 8)
        st.path_conds.append(_err_or_ok(_VCP_RC))
        st.path_conds.append(
            z3.Implies(
                z3.And(_VCP_RC == bv64(0), z3.UGT(clen, bv64(0))),
                z3.And(z3.UGE(_VCP_CONS, bv64(1)), z3.ULE(_VCP_CONS, clen)),
            )
        )
        new_ptr = z3.If(_VCP_RC == bv64(0), cptr + _VCP_CONS, cptr)
        new_len = z3.If(_VCP_RC == bv64(0), clen - _VCP_CONS, clen)
        st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), new_ptr, 8)
        st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), new_len, 8)
        clobber_caller_saved(st)
        st.regs[0] = _VCP_RC
        return True
    return False


def _vcp_inv(e, st):
    p, n = e.regs[0], e.regs[1]
    sp = st.sp
    cptr = load_le(st.mem, sp + bv64(32), 8)
    clen = load_le(st.mem, sp + bv64(40), 8)
    cnt = st.regs[19]
    return z3.And(
        sp == e.sp - bv64(128),
        z3.ULE(clen, n),
        cptr == p + (n - clen),
        z3.ULE(cnt, n - clen),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
    )


def _vcp_var(_e, st):
    return load_le(st.mem, st.sp + bv64(40), 8)


def _vcp_post(e, x):
    n = e.regs[1]
    return z3.Or(
        z3.And(x.regs[0] >= bv64(0), z3.ULE(x.regs[0], n)),
        x.regs[0] < bv64(0),
    )


# ---------------------------------------------------------------------------
# 7. mako_btx_validate_calls(const u8 *ptr, u64 len) -> i64
# ---------------------------------------------------------------------------
_VC_LRC = z3.BitVec("btx_vc_lrc", 64)
_VC_LCONS = z3.BitVec("btx_vc_lcons", 64)
_VC_PLEN = z3.BitVec("btx_vc_plen", 64)
_VC_PRC = z3.BitVec("btx_vc_prc", 64)


def _vc_setup(st):
    p, n = st.regs[0], st.regs[1]
    _add_region(st, "buf", p, n, writable=False)
    st.path_conds.extend([_bound(p, n), z3.ULE(n, bv64(1 << 20))])


def _vc_call(st, target, obls):
    if target == "mako_rlp_decode_list":
        out_ph, cur = st.regs[0], st.regs[1]
        check_mem_access(st, out_ph, SLICE_SIZE, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        cptr = load_le(st.mem, cur + bv64(SLICE_PTR), 8)
        clen = load_le(st.mem, cur + bv64(SLICE_LEN), 8)
        st.path_conds.append(_err_or_ok(_VC_LRC))
        st.path_conds.append(
            z3.Implies(
                z3.And(_VC_LRC == bv64(0), z3.UGT(clen, bv64(0))),
                z3.And(
                    z3.UGE(_VC_LCONS, bv64(1)),
                    z3.ULE(_VC_LCONS, clen),
                    z3.ULE(_VC_PLEN, _VC_LCONS),
                ),
            )
        )
        st.mem = store_le(st.mem, out_ph + bv64(SLICE_PTR), cptr, 8)
        st.mem = store_le(st.mem, out_ph + bv64(SLICE_LEN), _VC_PLEN, 8)
        new_ptr = z3.If(_VC_LRC == bv64(0), cptr + _VC_LCONS, cptr)
        new_len = z3.If(_VC_LRC == bv64(0), clen - _VC_LCONS, clen)
        st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), new_ptr, 8)
        st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), new_len, 8)
        clobber_caller_saved(st)
        st.regs[0] = _VC_LRC
        return True
    if target == "mako_btx_validate_calls_phase":
        p, n = st.regs[0], st.regs[1]
        check_mem_access(st, p, n, False, obls)
        clobber_caller_saved(st)
        st.regs[0] = _VC_PRC
        return True
    return False


def _vc_inv(e, st):
    p, n = e.regs[0], e.regs[1]
    sp = st.sp
    cptr = load_le(st.mem, sp + bv64(32), 8)
    clen = load_le(st.mem, sp + bv64(40), 8)
    phases = st.regs[19]
    return z3.And(
        sp == e.sp - bv64(64),
        z3.ULE(clen, n),
        cptr == p + (n - clen),
        z3.ULE(phases, bv64(MAKO_BTX_MAX_CALL_PHASES)),
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
    )


def _vc_var(_e, st):
    return bv64(MAKO_BTX_MAX_CALL_PHASES) - st.regs[19]


def _vc_post(_e, x):
    return z3.Or(
        z3.And(x.regs[0] >= bv64(0), z3.ULE(x.regs[0], bv64(MAKO_BTX_MAX_CALL_PHASES))),
        x.regs[0] < bv64(0),
    )


# ---------------------------------------------------------------------------
# 8. mako_btx_encode_body_fields(Slice *w, const MakoBaseTx *tx, const u8 *so) -> i64
# ---------------------------------------------------------------------------
def _ebf_setup(st):
    w, tx, so = st.regs[0], st.regs[1], st.regs[2]
    ac_p, ac_l = z3.BitVec("ebf_acp", 64), z3.BitVec("ebf_acl", 64)
    ca_p, ca_l = z3.BitVec("ebf_cap", 64), z3.BitVec("ebf_cal", 64)
    me_p, me_l = z3.BitVec("ebf_mep", 64), z3.BitVec("ebf_mel", 64)
    st.mem = store_le(st.mem, tx + bv64(BTX_ACCT_CHANGES + SLICE_PTR), ac_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_ACCT_CHANGES + SLICE_LEN), ac_l, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_CALLS + SLICE_PTR), ca_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_CALLS + SLICE_LEN), ca_l, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_METADATA + SLICE_PTR), me_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_METADATA + SLICE_LEN), me_l, 8)
    _add_region(st, "w", w, SLICE_SIZE, writable=True)
    _add_region(st, "tx", tx, BTX_SIZE, writable=False)
    _add_region(st, "so", so, ADDR_SIZE, writable=False)
    _add_region(st, "ac", ac_p, ac_l, writable=False)
    _add_region(st, "ca", ca_p, ca_l, writable=False)
    _add_region(st, "me", me_p, me_l, writable=False)
    st.path_conds.extend([
        _bound(w, SLICE_SIZE),
        _bound(tx, BTX_SIZE),
        z3.Or(so == bv64(0), _bound(so, ADDR_SIZE)),
        _bound(ac_p, ac_l),
        _bound(ca_p, ca_l),
        _bound(me_p, me_l),
        z3.ULE(ac_l, bv64(1 << 20)),
        z3.ULE(ca_l, bv64(1 << 20)),
        z3.ULE(me_l, bv64(1 << 20)),
        _disjoint(w, SLICE_SIZE, tx, BTX_SIZE),
    ])


def _ebf_call(st, target, obls):
    if target in ("mako_rlp_w_u64", "mako_btx_w_u128"):
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
    elif target == "mako_rlp_w_opt_addr":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], ADDR_SIZE, False, obls)
    elif target == "mako_rlp_w_u256":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], U256_SIZE, False, obls)
    elif target in ("mako_rlp_w_list", "mako_rlp_w_bytes"):
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
    elif target == "mako_btx_w_payer":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[2], ADDR_SIZE, False, obls)
    else:
        return False
    rc = _bvp("ebf_rc", st.pc)
    st.path_conds.append(_err_or_ok(rc))
    clobber_caller_saved(st)
    st.regs[0] = rc
    return True


def _ebf_post(_e, x):
    return _err_or_ok(x.regs[0])


# ---------------------------------------------------------------------------
# 9. mako_btx_encode_replay_fields(Slice *w, const MakoBaseTx *tx, const u8 *so) -> i64
# ---------------------------------------------------------------------------
def _erf_setup(st):
    _ebf_setup(st)
    st.path_conds.append(_bound(st.regs[2], ADDR_SIZE))


def _erf_call(st, target, obls):
    if target == "mako_rlp_w_u64":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
    elif target == "mako_rlp_w_addr":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], ADDR_SIZE, False, obls)
    elif target == "mako_rlp_w_u256":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], U256_SIZE, False, obls)
    elif target in ("mako_rlp_w_list", "mako_rlp_w_bytes"):
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
    elif target == "mako_btx_w_payer":
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        check_mem_access(st, st.regs[2], ADDR_SIZE, False, obls)
    else:
        return False
    rc = _bvp("erf_rc", st.pc)
    st.path_conds.append(_err_or_ok(rc))
    clobber_caller_saved(st)
    st.regs[0] = rc
    return True


def _erf_post(_e, x):
    return _err_or_ok(x.regs[0])


# ---------------------------------------------------------------------------
# 10. mako_btx_decode_body_fields(MakoBaseTx *out, Slice *cur) -> i64
# ---------------------------------------------------------------------------
_DBF_CPTR = z3.BitVec("btx_dbf_cptr", 64)
_DBF_CLEN = z3.BitVec("btx_dbf_clen", 64)


def _dbf_setup(st):
    out, cur = st.regs[0], st.regs[1]
    st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), _DBF_CPTR, 8)
    st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), _DBF_CLEN, 8)
    _add_region(st, "out", out, BTX_SIZE, writable=True)
    _add_region(st, "cur", cur, SLICE_SIZE, writable=True)
    _add_region(st, "cbuf", _DBF_CPTR, _DBF_CLEN, writable=False)
    st.path_conds.extend([
        _bound(out, BTX_SIZE),
        _bound(cur, SLICE_SIZE),
        _bound(_DBF_CPTR, _DBF_CLEN),
        z3.ULE(_DBF_CLEN, bv64(1 << 20)),
        _disjoint(out, BTX_SIZE, cur, SLICE_SIZE),
        _disjoint(out, BTX_SIZE, _DBF_CPTR, _DBF_CLEN),
        _disjoint(cur, SLICE_SIZE, _DBF_CPTR, _DBF_CLEN),
    ])


def _dbf_call(st, target, obls):
    if target == "mako_rlp_decode_u64":
        check_mem_access(st, st.regs[0], 8, True, obls)
        cur = st.regs[1]
    elif target == "mako_tx_decode_opt_addr":
        check_mem_access(st, st.regs[0], ADDR_SIZE, True, obls)
        check_mem_access(st, st.regs[1], 8, True, obls)
        cur = st.regs[2]
    elif target == "mako_rlp_decode_u256":
        check_mem_access(st, st.regs[0], U256_SIZE, True, obls)
        cur = st.regs[1]
    elif target == "mako_btx_decode_u128":
        check_mem_access(st, st.regs[0], 8, True, obls)
        check_mem_access(st, st.regs[1], 8, True, obls)
        cur = st.regs[2]
    elif target in ("mako_rlp_decode_list", "mako_rlp_decode_bytes"):
        check_mem_access(st, st.regs[0], SLICE_SIZE, True, obls)
        cur = st.regs[1]
    elif target == "mako_btx_decode_payer":
        check_mem_access(st, st.regs[0], 8, True, obls)
        check_mem_access(st, st.regs[1], ADDR_SIZE, True, obls)
        cur = st.regs[2]
    else:
        return False
    check_mem_access(st, cur, SLICE_SIZE, True, obls)
    old_ptr = load_le(st.mem, cur + bv64(SLICE_PTR), 8)
    old_len = load_le(st.mem, cur + bv64(SLICE_LEN), 8)
    rc = _bvp("dbf_rc", st.pc)
    nptr = _bvp("dbf_ptr", st.pc)
    nlen = _bvp("dbf_len", st.pc)
    st.path_conds.append(_err_or_ok(rc))
    st.path_conds.append(
        z3.Implies(
            rc == bv64(0),
            z3.And(z3.ULE(nlen, old_len), nptr == old_ptr + (old_len - nlen)),
        )
    )
    st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), z3.If(rc == bv64(0), nptr, old_ptr), 8)
    st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), z3.If(rc == bv64(0), nlen, old_len), 8)
    clobber_caller_saved(st)
    st.regs[0] = rc
    return True


def _dbf_post(e, x):
    out = e.regs[0]
    mp_ptr = load_le(x.mem, out + bv64(BTX_METERED_PAYLOAD + SLICE_PTR), 8)
    mp_len = load_le(x.mem, out + bv64(BTX_METERED_PAYLOAD + SLICE_LEN), 8)
    in_bounds = z3.And(
        z3.UGE(mp_ptr, _DBF_CPTR),
        z3.ULE(mp_ptr + mp_len, _DBF_CPTR + _DBF_CLEN),
        z3.UGE(mp_ptr + mp_len, mp_ptr),
    )
    return z3.If(x.regs[0] == bv64(MAKO_OK), in_bounds, x.regs[0] < bv64(0))


# ---------------------------------------------------------------------------
# 11. mako_btx_encode_signed(u8 *out, u64 cap, const MakoBaseTx *tx,
#                            u8 *scratch, u64 scratch_cap) -> i64
# ---------------------------------------------------------------------------
def _es_setup(st):
    out, cap, tx, scr, scap = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    sa_p, sa_l = z3.BitVec("es_sap", 64), z3.BitVec("es_sal", 64)
    pa_p, pa_l = z3.BitVec("es_pap", 64), z3.BitVec("es_pal", 64)
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_PTR), sa_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_LEN), sa_l, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_PAYER_AUTH + SLICE_PTR), pa_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_PAYER_AUTH + SLICE_LEN), pa_l, 8)
    _add_region(st, "out", out, cap, writable=True)
    _add_region(st, "tx", tx, BTX_SIZE, writable=False)
    _add_region(st, "scr", scr, scap, writable=True)
    _add_region(st, "sa", sa_p, sa_l, writable=False)
    _add_region(st, "pa", pa_p, pa_l, writable=False)
    st.path_conds.extend([
        _bound(out, cap),
        _bound(tx, BTX_SIZE),
        _bound(scr, scap),
        _bound(sa_p, sa_l),
        _bound(pa_p, pa_l),
        z3.ULE(cap, bv64(1 << 20)),
        z3.ULE(scap, bv64(1 << 20)),
        z3.ULE(sa_l, bv64(1 << 20)),
        z3.ULE(pa_l, bv64(1 << 20)),
        _disjoint(out, cap, tx, BTX_SIZE),
        _disjoint(out, cap, scr, scap),
        _disjoint(out, cap, sa_p, sa_l),
        _disjoint(out, cap, pa_p, pa_l),
        _disjoint(scr, scap, tx, BTX_SIZE),
    ])


def _es_call(st, target, obls):
    if target in ("mako_btx_encode_body_fields", "mako_rlp_w_bytes"):
        w = st.regs[0]
        check_mem_access(st, w, SLICE_SIZE, True, obls)
        if target == "mako_btx_encode_body_fields":
            check_mem_access(st, st.regs[1], BTX_SIZE, False, obls)
        else:
            check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        old_p = load_le(st.mem, w + bv64(SLICE_PTR), 8)
        old_r = load_le(st.mem, w + bv64(SLICE_LEN), 8)
        rc = _bvp("es_rc", st.pc)
        nrem = _bvp("es_rem", st.pc)
        st.path_conds.append(_err_or_ok(rc))
        st.path_conds.append(z3.Implies(rc == bv64(0), z3.ULE(nrem, old_r)))
        nptr = z3.If(rc == bv64(0), old_p + (old_r - nrem), old_p)
        st.mem = store_le(st.mem, w + bv64(SLICE_PTR), nptr, 8)
        st.mem = store_le(st.mem, w + bv64(SLICE_LEN), z3.If(rc == bv64(0), nrem, old_r), 8)
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    if target == "mako_rlp_encode_list_header":
        check_mem_access(st, st.regs[0], st.regs[1], True, obls)
        hlen = _bvp("es_hlen", st.pc)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(hlen, bv64(1)), z3.ULE(hlen, bv64(9)), z3.ULE(hlen, st.regs[1])),
                hlen < bv64(0),
            )
        )
        clobber_caller_saved(st)
        st.regs[0] = hlen
        return True
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], st.regs[2], True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        clobber_caller_saved(st)
        return True
    return False


def _es_post(e, x):
    out, cap = e.regs[0], e.regs[1]
    return z3.If(
        x.regs[0] >= bv64(0),
        z3.And(
            z3.UGE(x.regs[0], bv64(2)),
            z3.ULE(x.regs[0], cap),
            load_le(x.mem, out, 1) == z3.BitVecVal(MAKO_TX_BASE_AA, 8),
        ),
        x.regs[0] < bv64(0),
    )


# ---------------------------------------------------------------------------
# 12. mako_btx_decode_signed(MakoBaseTx *out, const u8 *in, u64 in_len) -> i64
# ---------------------------------------------------------------------------
def _ds_setup(st):
    out, inp, inlen = st.regs[0], st.regs[1], st.regs[2]
    _add_region(st, "out", out, BTX_SIZE, writable=True)
    _add_region(st, "inp", inp, inlen, writable=False)
    st.path_conds.extend([
        _bound(out, BTX_SIZE),
        _bound(inp, inlen),
        z3.ULE(inlen, bv64(1 << 20)),
        _disjoint(out, BTX_SIZE, inp, inlen),
    ])


def _ds_call(st, target, obls):
    if target in ("mako_rlp_decode_list", "mako_rlp_decode_bytes"):
        dst_sl, cur = st.regs[0], st.regs[1]
        check_mem_access(st, dst_sl, SLICE_SIZE, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        cptr = load_le(st.mem, cur + bv64(SLICE_PTR), 8)
        clen = load_le(st.mem, cur + bv64(SLICE_LEN), 8)
        rc = _bvp("ds_rc", st.pc)
        nrem = _bvp("ds_rem", st.pc)
        dlen = _bvp("ds_len", st.pc)
        st.path_conds.append(_err_or_ok(rc))
        st.path_conds.append(
            z3.Implies(
                rc == bv64(0),
                z3.And(z3.ULE(nrem, clen), z3.ULE(dlen, clen - nrem)),
            )
        )
        st.mem = store_le(st.mem, dst_sl + bv64(SLICE_PTR), cptr, 8)
        st.mem = store_le(st.mem, dst_sl + bv64(SLICE_LEN), dlen, 8)
        nptr = z3.If(rc == bv64(0), cptr + (clen - nrem), cptr)
        st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), nptr, 8)
        st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), z3.If(rc == bv64(0), nrem, clen), 8)
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    if target == "mako_btx_decode_body_fields":
        out, cur = st.regs[0], st.regs[1]
        check_mem_access(st, out, BTX_SIZE, True, obls)
        check_mem_access(st, cur, SLICE_SIZE, True, obls)
        cptr = load_le(st.mem, cur + bv64(SLICE_PTR), 8)
        clen = load_le(st.mem, cur + bv64(SLICE_LEN), 8)
        rc = _bvp("ds_rc", st.pc)
        nrem = _bvp("ds_rem", st.pc)
        ac_l = _bvp("ds_acl", st.pc)
        ca_l = _bvp("ds_cal", st.pc)
        st.path_conds.append(_err_or_ok(rc))
        st.path_conds.append(
            z3.Implies(
                rc == bv64(0),
                z3.And(z3.ULE(nrem, clen), z3.ULE(ac_l, clen), z3.ULE(ca_l, clen)),
            )
        )
        st.mem = store_le(st.mem, out + bv64(BTX_ACCT_CHANGES + SLICE_PTR), cptr, 8)
        st.mem = store_le(st.mem, out + bv64(BTX_ACCT_CHANGES + SLICE_LEN), ac_l, 8)
        st.mem = store_le(st.mem, out + bv64(BTX_CALLS + SLICE_PTR), cptr, 8)
        st.mem = store_le(st.mem, out + bv64(BTX_CALLS + SLICE_LEN), ca_l, 8)
        nptr = z3.If(rc == bv64(0), cptr + (clen - nrem), cptr)
        st.mem = store_le(st.mem, cur + bv64(SLICE_PTR), nptr, 8)
        st.mem = store_le(st.mem, cur + bv64(SLICE_LEN), z3.If(rc == bv64(0), nrem, clen), 8)
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    if target == "mako_btx_validate_acct_changes":
        check_mem_access(st, st.regs[0], st.regs[1], False, obls)
        rc = _bvp("ds_ac_cnt", st.pc)
        st.path_conds.append(
            z3.Or(
                z3.And(rc >= bv64(0), z3.ULE(rc, bv64(MAKO_BTX_MAX_ACCT_CHANGES))),
                rc < bv64(0),
            )
        )
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    if target == "mako_btx_validate_calls":
        check_mem_access(st, st.regs[0], st.regs[1], False, obls)
        rc = _bvp("ds_ca_cnt", st.pc)
        st.path_conds.append(
            z3.Or(
                z3.And(rc >= bv64(0), z3.ULE(rc, bv64(MAKO_BTX_MAX_CALL_PHASES))),
                rc < bv64(0),
            )
        )
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    return False


def _ds_post(e, x):
    out, inp, inlen = e.regs[0], e.regs[1], e.regs[2]
    b0 = load_le(e.mem, inp, 1)
    ok_inv = z3.And(
        z3.ULE(load_le(x.mem, out + bv64(BTX_ACCT_CHG_COUNT), 8), bv64(MAKO_BTX_MAX_ACCT_CHANGES)),
        z3.ULE(load_le(x.mem, out + bv64(BTX_CALL_PHASES), 8), bv64(MAKO_BTX_MAX_CALL_PHASES)),
        load_le(x.mem, out + bv64(BTX_RESERVED), 8) == bv64(0),
    )
    return z3.If(
        inlen == bv64(0),
        x.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        z3.If(
            b0 != z3.BitVecVal(MAKO_TX_BASE_AA, 8),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.If(x.regs[0] == bv64(MAKO_OK), ok_inv, x.regs[0] < bv64(0)),
        ),
    )


# ---------------------------------------------------------------------------
# 13. mako_btx_signing_hash(u8 *out32, u64 domain, const MakoBaseTx *tx,
#                           const u8 *so, u8 *scratch, u64 cap) -> i64
# ---------------------------------------------------------------------------
def _sh_setup(st):
    out32, tx, so, scr, cap = (
        st.regs[0],
        st.regs[2],
        st.regs[3],
        st.regs[4],
        st.regs[5],
    )
    sa_p, sa_l = z3.BitVec("sh_sap", 64), z3.BitVec("sh_sal", 64)
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_PTR), sa_p, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_LEN), sa_l, 8)
    _add_region(st, "out32", out32, B256_SIZE, writable=True)
    _add_region(st, "tx", tx, BTX_SIZE, writable=False)
    _add_region(st, "so", so, ADDR_SIZE, writable=False)
    _add_region(st, "scr", scr, cap, writable=True)
    _add_region(st, "sa", sa_p, sa_l, writable=False)
    st.path_conds.extend([
        _bound(out32, B256_SIZE),
        _bound(tx, BTX_SIZE),
        z3.Or(so == bv64(0), _bound(so, ADDR_SIZE)),
        _bound(scr, cap),
        _bound(sa_p, sa_l),
        z3.ULE(cap, bv64(1 << 20)),
        z3.ULE(sa_l, bv64(1 << 20)),
        _disjoint(out32, B256_SIZE, tx, BTX_SIZE),
        _disjoint(out32, B256_SIZE, scr, cap),
        _disjoint(scr, cap, tx, BTX_SIZE),
        _disjoint(scr, cap, sa_p, sa_l),
    ])


def _sh_call(st, target, obls):
    if target in (
        "mako_btx_encode_body_fields",
        "mako_btx_encode_replay_fields",
        "mako_rlp_w_bytes",
    ):
        w = st.regs[0]
        check_mem_access(st, w, SLICE_SIZE, True, obls)
        if target == "mako_rlp_w_bytes":
            check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        else:
            check_mem_access(st, st.regs[1], BTX_SIZE, False, obls)
        old_p = load_le(st.mem, w + bv64(SLICE_PTR), 8)
        old_r = load_le(st.mem, w + bv64(SLICE_LEN), 8)
        rc = _bvp("sh_rc", st.pc)
        nrem = _bvp("sh_rem", st.pc)
        st.path_conds.append(_err_or_ok(rc))
        st.path_conds.append(z3.Implies(rc == bv64(0), z3.ULE(nrem, old_r)))
        nptr = z3.If(rc == bv64(0), old_p + (old_r - nrem), old_p)
        st.mem = store_le(st.mem, w + bv64(SLICE_PTR), nptr, 8)
        st.mem = store_le(st.mem, w + bv64(SLICE_LEN), z3.If(rc == bv64(0), nrem, old_r), 8)
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    if target == "mako_rlp_encode_list_header":
        check_mem_access(st, st.regs[0], st.regs[1], True, obls)
        hlen = _bvp("sh_hlen", st.pc)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(hlen, bv64(1)), z3.ULE(hlen, bv64(9)), z3.ULE(hlen, st.regs[1])),
                hlen < bv64(0),
            )
        )
        clobber_caller_saved(st)
        st.regs[0] = hlen
        return True
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], st.regs[2], True, obls)
        check_mem_access(st, st.regs[1], st.regs[2], False, obls)
        clobber_caller_saved(st)
        return True
    if target == "mako_btx_domain_hash":
        check_mem_access(st, st.regs[0], B256_SIZE, True, obls)
        check_mem_access(st, st.regs[2], st.regs[3], False, obls)
        rc = _bvp("sh_drc", st.pc)
        st.path_conds.append(_err_or_ok(rc))
        clobber_caller_saved(st)
        st.regs[0] = rc
        return True
    return False


def _sh_post(e, x):
    dom, so = e.regs[1], e.regs[3]
    bad = z3.Or(
        z3.UGT(dom, bv64(MAKO_BTX_DOMAIN_REPLAY)),
        z3.And(dom != bv64(MAKO_BTX_DOMAIN_SENDER), so == bv64(0)),
    )
    return z3.If(bad, x.regs[0] == bv64(MAKO_ERR_INVALID), _err_or_ok(x.regs[0]))


# ---------------------------------------------------------------------------
# 14. mako_btx_validate_admission(const MakoBaseTx *tx, u64 local_cid) -> 0..4
# ---------------------------------------------------------------------------
def _va_setup(st):
    tx = st.regs[0]
    _add_region(st, "tx", tx, BTX_SIZE, writable=False)
    st.path_conds.append(_bound(tx, BTX_SIZE))


def _va_post(e, x):
    tx, lcid = e.regs[0], e.regs[1]
    cid = load_le(e.mem, tx + bv64(BTX_CHAIN_ID), 8)
    glim = load_le(e.mem, tx + bv64(BTX_GAS_LIMIT), 8)
    plo = load_le(e.mem, tx + bv64(BTX_MAX_PRIO_LO), 8)
    phi = load_le(e.mem, tx + bv64(BTX_MAX_PRIO_HI), 8)
    flo = load_le(e.mem, tx + bv64(BTX_MAX_FEE_LO), 8)
    fhi = load_le(e.mem, tx + bv64(BTX_MAX_FEE_HI), 8)
    prio128 = z3.Concat(phi, plo)
    fee128 = z3.Concat(fhi, flo)
    expected = z3.If(
        cid != lcid,
        bv64(MAKO_BTX_STATIC_CHAIN_ID),
        z3.If(
            z3.ULT(fee128, prio128),
            bv64(MAKO_BTX_STATIC_TIP_GT_CAP),
            z3.If(
                glim == bv64(0),
                bv64(MAKO_BTX_STATIC_ZERO_GAS),
                z3.If(
                    fee128 == z3.BitVecVal(0, 128),
                    bv64(MAKO_BTX_STATIC_ZERO_FEE),
                    bv64(MAKO_BTX_STATIC_OK),
                ),
            ),
        ),
    )
    return x.regs[0] == expected


# ---------------------------------------------------------------------------
# 15. mako_btx_validate_structure(const MakoBaseTx *tx) -> 0..4
# ---------------------------------------------------------------------------
_VS_SA_P = z3.BitVec("btx_vs_sap", 64)
_VS_SA_L = z3.BitVec("btx_vs_sal", 64)
_VS_PA_P = z3.BitVec("btx_vs_pap", 64)
_VS_PA_L = z3.BitVec("btx_vs_pal", 64)


def _is_named_k1(mem, ptr, ln):
    return z3.And(
        ln == bv64(85),
        load_le(mem, ptr, 8) == bv64(0),
        load_le(mem, ptr + bv64(8), 8) == bv64(0),
        load_le(mem, ptr + bv64(16), 4) == z3.BitVecVal(0x01000000, 32),
    )


def _vs_setup(st):
    tx = st.regs[0]
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_PTR), _VS_SA_P, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_SENDER_AUTH + SLICE_LEN), _VS_SA_L, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_PAYER_AUTH + SLICE_PTR), _VS_PA_P, 8)
    st.mem = store_le(st.mem, tx + bv64(BTX_PAYER_AUTH + SLICE_LEN), _VS_PA_L, 8)
    _add_region(st, "tx", tx, BTX_SIZE, writable=False)
    _add_region(st, "sa", _VS_SA_P, _VS_SA_L, writable=False)
    _add_region(st, "pa", _VS_PA_P, _VS_PA_L, writable=False)
    st.path_conds.extend([
        _bound(tx, BTX_SIZE),
        _bound(_VS_SA_P, _VS_SA_L),
        _bound(_VS_PA_P, _VS_PA_L),
        z3.ULE(_VS_SA_L, bv64(1 << 20)),
        z3.ULE(_VS_PA_L, bv64(1 << 20)),
    ])


def _vs_call(st, target, obls):
    if target == "mako_btx_is_named_k1":
        ptr, ln = st.regs[0], st.regs[1]
        check_mem_access(st, ptr, ln, False, obls)
        ok = _is_named_k1(st.mem, ptr, ln)
        clobber_caller_saved(st)
        st.regs[0] = z3.If(ok, bv64(1), bv64(0))
        return True
    return False


def _vs_post(e, x):
    tx = e.regs[0]
    phases = load_le(e.mem, tx + bv64(BTX_CALL_PHASES), 8)
    hs = load_le(e.mem, tx + bv64(BTX_HAS_SENDER), 8)
    pmode = load_le(e.mem, tx + bv64(BTX_PAYER_MODE), 8)
    ac_cnt = load_le(e.mem, tx + bv64(BTX_ACCT_CHG_COUNT), 8)
    sa_k1 = _is_named_k1(e.mem, _VS_SA_P, _VS_SA_L)
    pa_k1 = _is_named_k1(e.mem, _VS_PA_P, _VS_PA_L)
    sender_ok = z3.If(hs == bv64(0), _VS_SA_L == bv64(MAKO_BTX_K1_SIG_LEN), sa_k1)
    payer_ok = z3.If(
        pmode == bv64(MAKO_BTX_PAYER_NONE),
        _VS_PA_L == bv64(0),
        z3.If(
            pmode == bv64(MAKO_BTX_PAYER_OPEN),
            _VS_PA_L == bv64(MAKO_BTX_K1_SIG_LEN),
            z3.And(pmode == bv64(MAKO_BTX_PAYER_NAMED), pa_k1),
        ),
    )
    expected = z3.If(
        z3.UGT(phases, bv64(MAKO_BTX_MAX_CALL_PHASES)),
        bv64(MAKO_BTX_STRUCT_TOO_MANY_PHASES),
        z3.If(
            z3.Not(sender_ok),
            bv64(MAKO_BTX_STRUCT_BAD_SENDER_AUTH),
            z3.If(
                z3.Not(payer_ok),
                bv64(MAKO_BTX_STRUCT_BAD_PAYER_AUTH),
                z3.If(
                    z3.UGT(ac_cnt, bv64(MAKO_BTX_MAX_ACCT_CHANGES)),
                    bv64(MAKO_BTX_STRUCT_BAD_ACCT_CHANGE),
                    bv64(MAKO_BTX_STRUCT_OK),
                ),
            ),
        ),
    )
    return x.regs[0] == expected


# ---------------------------------------------------------------------------
# 16. mako_btx_k1_sig_has_strict_v(const u8 *raw, u64 len) -> 1 | 0
# ---------------------------------------------------------------------------
def _sv_setup(st):
    raw, n = st.regs[0], st.regs[1]
    _add_region(st, "raw", raw, n, writable=False)
    st.path_conds.extend([_bound(raw, n), z3.ULE(n, bv64(1 << 20))])


def _sv_post(e, x):
    raw, n = e.regs[0], e.regs[1]
    v64 = load_le(e.mem, raw + bv64(64), 1)
    ok = z3.And(
        n == bv64(MAKO_BTX_K1_SIG_LEN),
        z3.Or(v64 == z3.BitVecVal(27, 8), v64 == z3.BitVecVal(28, 8)),
    )
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


SPECS = [
    ProofSpec(
        name="mako_btx_w_u128",
        setup=_wu_setup,
        call_handler=_wu_call,
        postcond=_wu_post,
    ),
    ProofSpec(
        name="mako_btx_decode_u128",
        setup=_du_setup,
        call_handler=_du_call,
        postcond=_du_post,
    ),
    ProofSpec(
        name="mako_btx_w_payer",
        setup=_wp_setup,
        call_handler=_wp_call,
        postcond=_wp_post,
    ),
    ProofSpec(
        name="mako_btx_decode_payer",
        setup=_dp_setup,
        call_handler=_dp_call,
        postcond=_dp_post,
    ),
    ProofSpec(
        name="mako_btx_validate_acct_changes",
        setup=_vac_setup,
        call_handler=_vac_call,
        postcond=_vac_post,
    ),
    ProofSpec(
        name="mako_btx_validate_calls_phase",
        setup=_vcp_setup,
        call_handler=_vcp_call,
        loops=[
            LoopInvariant(
                label=".Lvcp_loop",
                invariant=_vcp_inv,
                variant=_vcp_var,
                havoc_regs=tuple(range(20)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_vcp_post,
    ),
    ProofSpec(
        name="mako_btx_validate_calls",
        setup=_vc_setup,
        call_handler=_vc_call,
        loops=[
            LoopInvariant(
                label=".Lvc_loop",
                invariant=_vc_inv,
                variant=_vc_var,
                havoc_regs=tuple(range(20)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ],
        postcond=_vc_post,
    ),
    ProofSpec(
        name="mako_btx_encode_body_fields",
        setup=_ebf_setup,
        call_handler=_ebf_call,
        postcond=_ebf_post,
    ),
    ProofSpec(
        name="mako_btx_encode_replay_fields",
        setup=_erf_setup,
        call_handler=_erf_call,
        postcond=_erf_post,
    ),
    ProofSpec(
        name="mako_btx_decode_body_fields",
        setup=_dbf_setup,
        call_handler=_dbf_call,
        postcond=_dbf_post,
    ),
    ProofSpec(
        name="mako_btx_encode_signed",
        setup=_es_setup,
        call_handler=_es_call,
        postcond=_es_post,
    ),
    ProofSpec(
        name="mako_btx_decode_signed",
        setup=_ds_setup,
        call_handler=_ds_call,
        postcond=_ds_post,
    ),
    ProofSpec(
        name="mako_btx_signing_hash",
        setup=_sh_setup,
        call_handler=_sh_call,
        postcond=_sh_post,
    ),
    ProofSpec(
        name="mako_btx_validate_admission",
        setup=_va_setup,
        postcond=_va_post,
    ),
    ProofSpec(
        name="mako_btx_validate_structure",
        setup=_vs_setup,
        call_handler=_vs_call,
        postcond=_vs_post,
    ),
    ProofSpec(
        name="mako_btx_k1_sig_has_strict_v",
        setup=_sv_setup,
        postcond=_sv_post,
    ),
]

for _s in SPECS:
    register_spec(_s)
