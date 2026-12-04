"""Formal verification specifications for src/common/primitives/precompile_abi.S."""

import z3

from aarch64_sem import MemRegion
from spec_api import ProofSpec, bv64, clobber_caller_saved, load_le, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13

MAKO_SCHED_UPG_COBALT = 13

ERR_SELS = [
    0x8E4A23D6,  # 0: Unauthorized(address)
    0x866B0041,  # 1: AlreadyActivated(bytes32)
    0xB9B2A425,  # 2: FeatureNotActivated(bytes32)
    0x0D89438E,  # 3: DelegateCallNotAllowed()
    0xBEABA5B7,  # 4: StaticCallNotAllowed()
    0xECCF5125,  # 5: AdminStorageNotEnabled()
    0x3EF39B81,  # 6: ZeroAdminAddress()
    0x6FB1B0E9,  # 7: NonPayable()
    0x1BC81CA9,  # 8: ProtocolNonceNotSupported()
    0xDF9B1C41,  # 9: InvalidNonceKey()
    0x422F1627,  # 10: InvalidReplayId()
    0xADC15572,  # 11: NonceOverflow()
    0xD54ED552,  # 12: InvalidExpiringNonceExpiry()
    0x4BA8E2AF,  # 13: ExpiringNonceReplay()
    0x4ADF682A,  # 14: ExpiringNonceSetFull()
    0x4E487B71,  # 15: Panic(uint256)
    0x08C379A0,  # 16: Error(string)
]

EVT_TOPICS = [
    bytes.fromhex("8c7a0ecdbb8d96e867e43ec1aef80027976ee493c18bef399fa799ed19752451"),
    bytes.fromhex("15bf65a782c3258c63268ba9d7aed710cf9f9315d3687d9a4632ccdad7926c84"),
    bytes.fromhex("4eb572e99196bed0270fbd5b17a948e19c3f50a97838cb0d2a75a823ff8e6c50"),
]


def _pcond(st):
    return z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)


def _bswap32(v32):
    return z3.Concat(
        z3.Extract(7, 0, v32),
        z3.Extract(15, 8, v32),
        z3.Extract(23, 16, v32),
        z3.Extract(31, 24, v32),
    )


def _bswap64(v64):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v64) for i in range(8)])


def _addr_is_zero(mem, ptr):
    w0 = load_le(mem, ptr, 8)
    w1 = load_le(mem, ptr + bv64(8), 8)
    w2 = z3.ZeroExt(32, load_le(mem, ptr + bv64(16), 4))
    return (w0 | w1 | w2) == bv64(0)


def _addr_eq(mem, a, b):
    return z3.And(
        load_le(mem, a, 8) == load_le(mem, b, 8),
        load_le(mem, a + bv64(8), 8) == load_le(mem, b + bv64(8), 8),
        load_le(mem, a + bv64(16), 4) == load_le(mem, b + bv64(16), 4),
    )


def _disjoint(a, alen, b, blen):
    return z3.Or(z3.UGE(a, b + blen), z3.UGE(b, a + alen))


def _valid_ptr(p, max_len):
    return z3.And(z3.UGE(p, bv64(0x10000)), z3.ULE(p, bv64(0x0000_FFFF_0000_0000) - max_len))


# ---------------------------------------------------------------------------
# 1. mako_pabi_selector_extract
# ---------------------------------------------------------------------------
def _setup_selector_extract(st):
    out = st.regs[0]
    data = st.regs[1]
    n = st.regs[2]
    st.path_conds.append(z3.ULE(n, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(out, bv64(4)))
    st.path_conds.append(_valid_ptr(data, n))
    st.path_conds.append(_disjoint(out, bv64(4), data, n))
    st.regions.append(MemRegion("out", out, bv64(4), writable=True))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _post_selector_extract(entry, ex):
    out, data, n = entry.regs[0], entry.regs[1], entry.regs[2]
    ret = ex.regs[0]
    w_out = load_le(ex.mem, out, 4)
    w_in = _bswap32(load_le(entry.mem, data, 4))
    return z3.If(
        z3.ULT(n, bv64(4)),
        z3.And(ret == bv64(MAKO_ERR_BOUNDS), w_out == z3.BitVecVal(0, 32)),
        z3.And(ret == bv64(MAKO_OK), w_out == w_in),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_selector_extract",
        setup=_setup_selector_extract,
        postcond=_post_selector_extract,
    )
)


# ---------------------------------------------------------------------------
# 2. mako_pabi_activation_selector_id
# ---------------------------------------------------------------------------
def _post_act_sel_id(entry, ex):
    s = z3.Extract(31, 0, entry.regs[0])
    en = entry.regs[1]
    exp = z3.If(
        s == z3.BitVecVal(0xBA87AF80, 32),
        bv64(0),
        z3.If(
            s == z3.BitVecVal(0xDE5BFD9B, 32),
            bv64(1),
            z3.If(
                s == z3.BitVecVal(0xF851A440, 32),
                bv64(2),
                z3.If(
                    s == z3.BitVecVal(0x704B6C02, 32),
                    z3.If(en != bv64(0), bv64(3), bv64(MAKO_ERR_NOT_FOUND)),
                    z3.If(
                        s == z3.BitVecVal(0x59DB6E85, 32),
                        bv64(4),
                        z3.If(
                            s == z3.BitVecVal(0x22EEE84C, 32),
                            bv64(5),
                            bv64(MAKO_ERR_NOT_FOUND),
                        ),
                    ),
                ),
            ),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_activation_selector_id",
        postcond=_post_act_sel_id,
    )
)


# ---------------------------------------------------------------------------
# 3. mako_pabi_txctx_selector_id
# ---------------------------------------------------------------------------
def _post_txctx_sel_id(entry, ex):
    s = z3.Extract(31, 0, entry.regs[0])
    exp = z3.If(
        s == z3.BitVecVal(0xBEAD3F50, 32),
        bv64(0),
        z3.If(
            s == z3.BitVecVal(0x690B3A9D, 32),
            bv64(1),
            z3.If(
                s == z3.BitVecVal(0xE14FE3F3, 32),
                bv64(2),
                bv64(MAKO_ERR_NOT_FOUND),
            ),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_txctx_selector_id",
        postcond=_post_txctx_sel_id,
    )
)


# ---------------------------------------------------------------------------
# 4. mako_pabi_nonce_selector_id
# ---------------------------------------------------------------------------
def _post_nonce_sel_id(entry, ex):
    s = z3.Extract(31, 0, entry.regs[0])
    return ex.regs[0] == z3.If(
        s == z3.BitVecVal(0x89535803, 32), bv64(0), bv64(MAKO_ERR_NOT_FOUND)
    )


register_spec(
    ProofSpec(
        name="mako_pabi_nonce_selector_id",
        postcond=_post_nonce_sel_id,
    )
)


# ---------------------------------------------------------------------------
# 5. mako_pabi_error_selector
# ---------------------------------------------------------------------------
def _post_error_selector(entry, ex):
    idx = entry.regs[0]
    ret = ex.regs[0]
    cases = [z3.Implies(z3.UGE(idx, bv64(len(ERR_SELS))), ret == bv64(MAKO_ERR_NOT_FOUND))]
    for k, sel in enumerate(ERR_SELS):
        cases.append(z3.Implies(idx == bv64(k), ret == bv64(sel)))
    return z3.And(*cases)


register_spec(
    ProofSpec(
        name="mako_pabi_error_selector",
        postcond=_post_error_selector,
    )
)


# ---------------------------------------------------------------------------
# 6. mako_pabi_event_topic
# ---------------------------------------------------------------------------
def _setup_event_topic(st):
    out = st.regs[0]
    st.path_conds.append(_valid_ptr(out, bv64(32)))
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))


def _post_event_topic(entry, ex):
    out, idx = entry.regs[0], entry.regs[1]
    ret = ex.regs[0]
    cases = [z3.Implies(z3.UGE(idx, bv64(len(EVT_TOPICS))), ret == bv64(MAKO_ERR_NOT_FOUND))]
    for k, raw in enumerate(EVT_TOPICS):
        words = [int.from_bytes(raw[8 * i : 8 * i + 8], "little") for i in range(4)]
        checks = [ret == bv64(MAKO_OK)] + [
            load_le(ex.mem, out + bv64(8 * i), 8) == bv64(words[i]) for i in range(4)
        ]
        cases.append(z3.Implies(idx == bv64(k), z3.And(*checks)))
    return z3.And(*cases)


register_spec(
    ProofSpec(
        name="mako_pabi_event_topic",
        setup=_setup_event_topic,
        postcond=_post_event_topic,
    )
)


# ---------------------------------------------------------------------------
# 7. mako_pabi_calldata_gas
# ---------------------------------------------------------------------------
def _post_calldata_gas(entry, ex):
    blen = entry.regs[0]
    wgas = entry.regs[1]
    q = z3.LShR(blen, bv64(5))
    words = z3.If((blen & bv64(31)) != bv64(0), q + bv64(1), q)
    hi = z3.Extract(127, 64, z3.ZeroExt(64, words) * z3.ZeroExt(64, wgas))
    lo = words * wgas
    exp = z3.If(hi != bv64(0), bv64((1 << 64) - 1), lo)
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_calldata_gas",
        postcond=_post_calldata_gas,
    )
)


# ---------------------------------------------------------------------------
# 8. mako_pabi_error_is_system
# ---------------------------------------------------------------------------
def _post_error_is_system(entry, ex):
    k = entry.regs[0]
    is_sys = z3.Or(k == bv64(0), k == bv64(1), k == bv64(4), k == bv64(7))
    return ex.regs[0] == z3.If(is_sys, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_pabi_error_is_system",
        postcond=_post_error_is_system,
    )
)


# ---------------------------------------------------------------------------
# 9. mako_pabi_encode_panic
# ---------------------------------------------------------------------------
def _setup_encode_panic(st):
    out = st.regs[0]
    st.path_conds.append(_valid_ptr(out, bv64(36)))
    st.regions.append(MemRegion("out", out, bv64(36), writable=True))


def _post_encode_panic(entry, ex):
    out, code = entry.regs[0], entry.regs[1]
    return z3.And(
        ex.regs[0] == bv64(36),
        load_le(ex.mem, out, 4) == z3.BitVecVal(0x717B484E, 32),
        load_le(ex.mem, out + bv64(4), 8) == bv64(0),
        load_le(ex.mem, out + bv64(12), 8) == bv64(0),
        load_le(ex.mem, out + bv64(20), 8) == bv64(0),
        load_le(ex.mem, out + bv64(28), 8) == _bswap64(code),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_encode_panic",
        setup=_setup_encode_panic,
        postcond=_post_encode_panic,
    )
)


# ---------------------------------------------------------------------------
# 10. mako_pabi_encode_err_empty
# ---------------------------------------------------------------------------
def _setup_encode_err_empty(st):
    out = st.regs[0]
    st.path_conds.append(_valid_ptr(out, bv64(4)))
    st.regions.append(MemRegion("out", out, bv64(4), writable=True))


def _post_encode_err_empty(entry, ex):
    out, sel = entry.regs[0], z3.Extract(31, 0, entry.regs[1])
    return z3.And(ex.regs[0] == bv64(4), load_le(ex.mem, out, 4) == _bswap32(sel))


register_spec(
    ProofSpec(
        name="mako_pabi_encode_err_empty",
        setup=_setup_encode_err_empty,
        postcond=_post_encode_err_empty,
    )
)


# ---------------------------------------------------------------------------
# 11. mako_pabi_encode_err_addr
# ---------------------------------------------------------------------------
def _setup_encode_err_addr(st):
    out, addr = st.regs[0], st.regs[2]
    st.path_conds.append(_valid_ptr(out, bv64(36)))
    st.path_conds.append(_valid_ptr(addr, bv64(20)))
    st.path_conds.append(_disjoint(out, bv64(36), addr, bv64(20)))
    st.regions.append(MemRegion("out", out, bv64(36), writable=True))
    st.regions.append(MemRegion("addr", addr, bv64(20), writable=False))


def _post_encode_err_addr(entry, ex):
    out, sel, addr = entry.regs[0], z3.Extract(31, 0, entry.regs[1]), entry.regs[2]
    return z3.And(
        ex.regs[0] == bv64(36),
        load_le(ex.mem, out, 4) == _bswap32(sel),
        load_le(ex.mem, out + bv64(4), 8) == bv64(0),
        load_le(ex.mem, out + bv64(12), 4) == z3.BitVecVal(0, 32),
        load_le(ex.mem, out + bv64(16), 8) == load_le(entry.mem, addr, 8),
        load_le(ex.mem, out + bv64(24), 8) == load_le(entry.mem, addr + bv64(8), 8),
        load_le(ex.mem, out + bv64(32), 4) == load_le(entry.mem, addr + bv64(16), 4),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_encode_err_addr",
        setup=_setup_encode_err_addr,
        postcond=_post_encode_err_addr,
    )
)


# ---------------------------------------------------------------------------
# 12. mako_pabi_encode_err_b32
# ---------------------------------------------------------------------------
def _setup_encode_err_b32(st):
    out, b32 = st.regs[0], st.regs[2]
    st.path_conds.append(_valid_ptr(out, bv64(36)))
    st.path_conds.append(_valid_ptr(b32, bv64(32)))
    st.path_conds.append(_disjoint(out, bv64(36), b32, bv64(32)))
    st.regions.append(MemRegion("out", out, bv64(36), writable=True))
    st.regions.append(MemRegion("b32", b32, bv64(32), writable=False))


def _post_encode_err_b32(entry, ex):
    out, sel, b32 = entry.regs[0], z3.Extract(31, 0, entry.regs[1]), entry.regs[2]
    return z3.And(
        ex.regs[0] == bv64(36),
        load_le(ex.mem, out, 4) == _bswap32(sel),
        load_le(ex.mem, out + bv64(4), 8) == load_le(entry.mem, b32, 8),
        load_le(ex.mem, out + bv64(12), 8) == load_le(entry.mem, b32 + bv64(8), 8),
        load_le(ex.mem, out + bv64(20), 8) == load_le(entry.mem, b32 + bv64(16), 8),
        load_le(ex.mem, out + bv64(28), 8) == load_le(entry.mem, b32 + bv64(24), 8),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_encode_err_b32",
        setup=_setup_encode_err_b32,
        postcond=_post_encode_err_b32,
    )
)


# ---------------------------------------------------------------------------
# 13. mako_pabi_encode_decode_fail
# ---------------------------------------------------------------------------
_DF_CTX = {}


def _setup_encode_decode_fail(st):
    _DF_CTX.clear()
    out, cap, msg, mlen = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
    st.path_conds.append(z3.ULE(cap, bv64(1 << 20)))
    st.path_conds.append(z3.ULE(mlen, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(out, cap))
    st.path_conds.append(_valid_ptr(msg, mlen))
    st.path_conds.append(_disjoint(out, cap, msg, mlen))
    st.regions.append(MemRegion("out", out, cap, writable=True))
    st.regions.append(MemRegion("msg", msg, mlen, writable=False))
    _DF_CTX["out"] = out
    _DF_CTX["cap"] = cap
    _DF_CTX["msg"] = msg
    _DF_CTX["mlen"] = mlen


def _call_encode_decode_fail(st, target, obls):
    if target == "mako_bytes_copy":
        pcond = _pcond(st)
        out = _DF_CTX["out"]
        cap = _DF_CTX["cap"]
        msg = _DF_CTX["msg"]
        mlen = _DF_CTX["mlen"]
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obls.append(
            (
                "bytes_copy_args",
                z3.Implies(
                    pcond,
                    z3.And(
                        dst == out + bv64(4),
                        src == msg,
                        n == mlen,
                        z3.UGE(cap, bv64(4)),
                        z3.ULE(n, cap - bv64(4)),
                        n != bv64(0),
                    ),
                ),
            )
        )
        clobber_caller_saved(st, "bytes_copy")
        st.regs[0] = bv64(0)
        return True
    return False


def _post_encode_decode_fail(entry, ex):
    out, cap = entry.regs[0], entry.regs[1]
    sel = z3.Extract(31, 0, entry.regs[2])
    mlen, compact = entry.regs[4], entry.regs[5]
    ret = ex.regs[0]
    sel_ok = load_le(ex.mem, out, 4) == _bswap32(sel)
    too_small = z3.Or(
        z3.ULT(cap, bv64(4)),
        z3.And(compact == bv64(0), z3.UGT(mlen, cap - bv64(4))),
    )
    sel_only = z3.Or(compact != bv64(0), mlen == bv64(0))
    return z3.If(
        too_small,
        ret == bv64(MAKO_ERR_BOUNDS),
        z3.If(
            sel_only,
            z3.And(ret == bv64(4), sel_ok),
            z3.And(ret == mlen + bv64(4), sel_ok),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_encode_decode_fail",
        setup=_setup_encode_decode_fail,
        call_handler=_call_encode_decode_fail,
        postcond=_post_encode_decode_fail,
    )
)


# ---------------------------------------------------------------------------
# 14. mako_pabi_decode_call_empty
# ---------------------------------------------------------------------------
def _setup_decode_call_empty(st):
    data, n = st.regs[0], st.regs[1]
    st.path_conds.append(z3.ULE(n, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(data, n))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _post_decode_call_empty(entry, ex):
    data, n = entry.regs[0], entry.regs[1]
    exp_sel = z3.Extract(31, 0, entry.regs[2])
    ok = z3.And(z3.UGE(n, bv64(4)), _bswap32(load_le(entry.mem, data, 4)) == exp_sel)
    return ex.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_NOT_FOUND))


register_spec(
    ProofSpec(
        name="mako_pabi_decode_call_empty",
        setup=_setup_decode_call_empty,
        postcond=_post_decode_call_empty,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_pabi_decode_call_b32
# ---------------------------------------------------------------------------
def _setup_decode_call_b32(st):
    out, data, n = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(n, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(out, bv64(32)))
    st.path_conds.append(_valid_ptr(data, n))
    st.path_conds.append(_disjoint(out, bv64(32), data, n))
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _post_decode_call_b32(entry, ex):
    out, data, n = entry.regs[0], entry.regs[1], entry.regs[2]
    exp_sel = z3.Extract(31, 0, entry.regs[3])
    sel_ok = z3.And(z3.UGE(n, bv64(4)), _bswap32(load_le(entry.mem, data, 4)) == exp_sel)
    copied = z3.And(
        load_le(ex.mem, out, 8) == load_le(entry.mem, data + bv64(4), 8),
        load_le(ex.mem, out + bv64(8), 8) == load_le(entry.mem, data + bv64(12), 8),
        load_le(ex.mem, out + bv64(16), 8) == load_le(entry.mem, data + bv64(20), 8),
        load_le(ex.mem, out + bv64(24), 8) == load_le(entry.mem, data + bv64(28), 8),
    )
    return z3.If(
        z3.Not(sel_ok),
        ex.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.If(
            z3.ULT(n, bv64(36)),
            ex.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(ex.regs[0] == bv64(MAKO_OK), copied),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_decode_call_b32",
        setup=_setup_decode_call_b32,
        postcond=_post_decode_call_b32,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_pabi_decode_call_addr
# ---------------------------------------------------------------------------
def _setup_decode_call_addr(st):
    out, data, n = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(n, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(out, bv64(20)))
    st.path_conds.append(_valid_ptr(data, n))
    st.path_conds.append(_disjoint(out, bv64(20), data, n))
    st.regions.append(MemRegion("out", out, bv64(20), writable=True))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _post_decode_call_addr(entry, ex):
    out, data, n = entry.regs[0], entry.regs[1], entry.regs[2]
    exp_sel = z3.Extract(31, 0, entry.regs[3])
    sel_ok = z3.And(z3.UGE(n, bv64(4)), _bswap32(load_le(entry.mem, data, 4)) == exp_sel)
    pad_zero = (
        load_le(entry.mem, data + bv64(4), 8)
        | z3.ZeroExt(32, load_le(entry.mem, data + bv64(12), 4))
    ) == bv64(0)
    copied = z3.And(
        load_le(ex.mem, out, 8) == load_le(entry.mem, data + bv64(16), 8),
        load_le(ex.mem, out + bv64(8), 8) == load_le(entry.mem, data + bv64(24), 8),
        load_le(ex.mem, out + bv64(16), 4) == load_le(entry.mem, data + bv64(32), 4),
    )
    return z3.If(
        z3.Not(sel_ok),
        ex.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.If(
            z3.Or(z3.ULT(n, bv64(36)), z3.Not(pad_zero)),
            ex.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(ex.regs[0] == bv64(MAKO_OK), copied),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_decode_call_addr",
        setup=_setup_decode_call_addr,
        postcond=_post_decode_call_addr,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_pabi_decode_call_get_nonce
# ---------------------------------------------------------------------------
def _setup_decode_call_get_nonce(st):
    out_a, out_k, data, n = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(n, bv64(1 << 20)))
    st.path_conds.append(_valid_ptr(out_a, bv64(20)))
    st.path_conds.append(_valid_ptr(out_k, bv64(32)))
    st.path_conds.append(_valid_ptr(data, n))
    st.path_conds.append(_disjoint(out_a, bv64(20), out_k, bv64(32)))
    st.path_conds.append(_disjoint(out_a, bv64(20), data, n))
    st.path_conds.append(_disjoint(out_k, bv64(32), data, n))
    st.regions.append(MemRegion("out_a", out_a, bv64(20), writable=True))
    st.regions.append(MemRegion("out_k", out_k, bv64(32), writable=True))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _post_decode_call_get_nonce(entry, ex):
    out_a, out_k, data, n = entry.regs[0], entry.regs[1], entry.regs[2], entry.regs[3]
    sel_ok = z3.And(
        z3.UGE(n, bv64(4)),
        _bswap32(load_le(entry.mem, data, 4)) == z3.BitVecVal(0x89535803, 32),
    )
    pad_zero = (
        load_le(entry.mem, data + bv64(4), 8)
        | z3.ZeroExt(32, load_le(entry.mem, data + bv64(12), 4))
    ) == bv64(0)
    copied = z3.And(
        load_le(ex.mem, out_a, 8) == load_le(entry.mem, data + bv64(16), 8),
        load_le(ex.mem, out_a + bv64(8), 8) == load_le(entry.mem, data + bv64(24), 8),
        load_le(ex.mem, out_a + bv64(16), 4) == load_le(entry.mem, data + bv64(32), 4),
        load_le(ex.mem, out_k, 8) == _bswap64(load_le(entry.mem, data + bv64(60), 8)),
        load_le(ex.mem, out_k + bv64(8), 8) == _bswap64(load_le(entry.mem, data + bv64(52), 8)),
        load_le(ex.mem, out_k + bv64(16), 8) == _bswap64(load_le(entry.mem, data + bv64(44), 8)),
        load_le(ex.mem, out_k + bv64(24), 8) == _bswap64(load_le(entry.mem, data + bv64(36), 8)),
    )
    return z3.If(
        z3.Not(sel_ok),
        ex.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.If(
            z3.Or(z3.ULT(n, bv64(68)), z3.Not(pad_zero)),
            ex.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(ex.regs[0] == bv64(MAKO_OK), copied),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_pabi_decode_call_get_nonce",
        setup=_setup_decode_call_get_nonce,
        postcond=_post_decode_call_get_nonce,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_pabi_check_activation_guard
# ---------------------------------------------------------------------------
def _setup_act_guard(st):
    val = st.regs[2]
    st.path_conds.append(_valid_ptr(val, bv64(32)))
    st.regions.append(MemRegion("val", val, bv64(32), writable=False))


def _post_act_guard(entry, ex):
    is_dir, upg, val = entry.regs[0], entry.regs[1], entry.regs[2]
    nz = (
        load_le(entry.mem, val, 8)
        | load_le(entry.mem, val + bv64(8), 8)
        | load_le(entry.mem, val + bv64(16), 8)
        | load_le(entry.mem, val + bv64(24), 8)
    ) != bv64(0)
    exp = z3.If(
        is_dir == bv64(0),
        bv64(1),
        z3.If(z3.And(z3.UGE(upg, bv64(MAKO_SCHED_UPG_COBALT)), nz), bv64(2), bv64(0)),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_check_activation_guard",
        setup=_setup_act_guard,
        postcond=_post_act_guard,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_pabi_check_activation_mutate
# ---------------------------------------------------------------------------
def _setup_act_mutate(st):
    caller, admin = st.regs[1], st.regs[2]
    st.path_conds.append(_valid_ptr(caller, bv64(20)))
    st.path_conds.append(_valid_ptr(admin, bv64(20)))
    st.regions.append(MemRegion("caller", caller, bv64(20), writable=False))
    st.regions.append(MemRegion("admin", admin, bv64(20), writable=False))


def _post_act_mutate(entry, ex):
    is_st, caller, admin = entry.regs[0], entry.regs[1], entry.regs[2]
    to_act, cur_act = entry.regs[3], entry.regs[4]
    unauth = z3.Or(
        _addr_is_zero(entry.mem, caller),
        _addr_is_zero(entry.mem, admin),
        z3.Not(_addr_eq(entry.mem, caller, admin)),
    )
    exp = z3.If(
        is_st != bv64(0),
        bv64(1),
        z3.If(
            unauth,
            bv64(4),
            z3.If(
                to_act != bv64(0),
                z3.If(cur_act != bv64(0), bv64(5), bv64(0)),
                z3.If(cur_act == bv64(0), bv64(6), bv64(0)),
            ),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_check_activation_mutate",
        setup=_setup_act_mutate,
        postcond=_post_act_mutate,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_pabi_check_set_admin
# ---------------------------------------------------------------------------
def _setup_set_admin(st):
    new_adm, caller, admin = st.regs[2], st.regs[3], st.regs[4]
    st.path_conds.append(_valid_ptr(new_adm, bv64(20)))
    st.path_conds.append(_valid_ptr(caller, bv64(20)))
    st.path_conds.append(_valid_ptr(admin, bv64(20)))
    st.regions.append(MemRegion("new_adm", new_adm, bv64(20), writable=False))
    st.regions.append(MemRegion("caller", caller, bv64(20), writable=False))
    st.regions.append(MemRegion("admin", admin, bv64(20), writable=False))


def _post_set_admin(entry, ex):
    is_st, en = entry.regs[0], entry.regs[1]
    new_adm, caller, admin = entry.regs[2], entry.regs[3], entry.regs[4]
    unauth = z3.Or(
        _addr_is_zero(entry.mem, caller),
        _addr_is_zero(entry.mem, admin),
        z3.Not(_addr_eq(entry.mem, caller, admin)),
    )
    exp = z3.If(
        is_st != bv64(0),
        bv64(1),
        z3.If(
            en == bv64(0),
            bv64(2),
            z3.If(
                _addr_is_zero(entry.mem, new_adm),
                bv64(3),
                z3.If(unauth, bv64(4), bv64(0)),
            ),
        ),
    )
    return ex.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_pabi_check_set_admin",
        setup=_setup_set_admin,
        postcond=_post_set_admin,
    )
)
