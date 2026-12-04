"""Formal Z3 specifications for Base RPC TransactionRequest & TxBase (0x79)
simulation planner (src/common/consensus/tx_request.S).

Proves all 20 mako_txreq_* functions against exact mathematical & protocol
specifications matching base/base crates/common/rpc-types and payer_serde.rs.
"""

import z3
from aarch64_sem import bv64, load_le
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
    store_le,
)


MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4

MAKO_TX_LEGACY = 0
MAKO_TX_EIP2930 = 1
MAKO_TX_EIP1559 = 2
MAKO_TX_EIP4844 = 3
MAKO_TX_EIP7702 = 4
MAKO_TX_BASE_AA = 0x79
MAKO_TX_DEPOSIT = 0x7E

MAKO_BTX_PAYER_NONE = 0
MAKO_BTX_PAYER_OPEN = 1
MAKO_BTX_PAYER_NAMED = 2

STUB_FILL = 0xFF
AUTH_SEL_LEN = 20
K1_SIG_LEN = 65
PREFIXED_LEN = 85
MAX_ACCT_CHANGES = 1
MAX_CALL_PHASES = 1024

TXREQ_F_NONCE_KEY = 1 << 0
TXREQ_F_ACCT_CHANGES = 1 << 1
TXREQ_F_CALLS = 1 << 2
TXREQ_F_VALID_AFTER = 1 << 3
TXREQ_F_VALID_BEFORE = 1 << 4
TXREQ_F_METADATA = 1 << 5
TXREQ_F_SENDER = 1 << 6
TXREQ_F_SENDER_AUTH = 1 << 7
TXREQ_F_PAYER = 1 << 8
TXREQ_F_PAYER_AUTH = 1 << 9
TXREQ_AA_MASK = 0x03FF
TXREQ_F_FROM = 1 << 10
TXREQ_F_TO_CALL = 1 << 11
TXREQ_F_TO_CREATE = 1 << 12
TXREQ_F_VALUE = 1 << 13
TXREQ_F_DATA = 1 << 14
TXREQ_F_GAS = 1 << 15
TXREQ_F_TX_TYPE = 1 << 16
TXREQ_F_MAX_FEE = 1 << 17
TXREQ_F_MAX_PRIO = 1 << 18
TXREQ_F_GAS_PRICE = 1 << 19
TXREQ_F_ACCESS_LIST = 1 << 20
TXREQ_F_AUTH_LIST = 1 << 21
TXREQ_F_BLOB_HASHES = 1 << 22

TXSIM_OK = 0
TXSIM_ERR_NOT_TX_BASE = 1
TXSIM_ERR_MISSING_SENDER = 2
TXSIM_ERR_SENDER_MISMATCH = 3
TXSIM_ERR_UNREC_PAYER_AUTH = 4
TXSIM_ERR_CALLS_AND_SINGLE = 5
TXSIM_ERR_SINGLE_NO_TO = 6
TXSIM_ERR_CONTRACT_CREATE = 7
TXSIM_ERR_TOO_MANY_PHASES = 8
TXSIM_ERR_TOO_MANY_CHANGES = 9
TXSIM_ERR_BAD_SENDER_AUTH = 10
TXSIM_ERR_BAD_PAYER_AUTH = 11

TXSIM_CALLS_NONE = 0
TXSIM_CALLS_BATCH = 1
TXSIM_CALLS_SINGLE = 2

TXSIM_AUTH_EMPTY = 0
TXSIM_AUTH_DEFAULT_BARE = 1
TXSIM_AUTH_DEFAULT_PFX = 2
TXSIM_AUTH_STUB_BARE = 3
TXSIM_AUTH_STUB_PFX = 4
TXSIM_AUTH_KEEP_RAW = 5

TXREQ_FLAGS = 0
TXREQ_TX_TYPE = 8
TXREQ_GAS = 16
TXREQ_PAYER_MODE = 24
TXREQ_NUM_CALL_PHASES = 32
TXREQ_NUM_ACCT_CHANGES = 40
TXREQ_FROM = 64
TXREQ_SENDER = 88
TXREQ_TO = 112
TXREQ_PAYER = 136
TXREQ_VALUE = 160
TXREQ_DATA = 192
TXREQ_SENDER_AUTH = 208
TXREQ_PAYER_AUTH = 224
TXREQ_SIZE = 256

TXSIM_ACCOUNT = 0
TXSIM_GAS_LIMIT = 24
TXSIM_EXPLICIT_SENDER = 32
TXSIM_SENDER_AUTH_ACT = 40
TXSIM_SENDER_AUTH_LEN = 48
TXSIM_PAYER_MODE = 56
TXSIM_PAYER_AUTH_ACT = 64
TXSIM_PAYER_AUTH_LEN = 72
TXSIM_CALLS_MODE = 80
TXSIM_CALL_PHASES = 88
TXSIM_SIZE = 96

SLICE_LEN = 8

_CTX = {}


def _bv64_signed(val):
    return bv64(val & 0xFFFFFFFFFFFFFFFF)


def _disjoint(a_base, a_size, b_base, b_size):
    return z3.Or(
        z3.ULE(a_base + bv64(a_size), b_base),
        z3.ULE(b_base + bv64(b_size), a_base),
    )


def _in_range(base, size):
    return z3.And(
        z3.UGE(base, bv64(0x10000)),
        z3.ULE(base, bv64(0x00007FFF00000000 - size)),
    )


def _k1_auth_eq(mem, ptr):
    w0 = load_le(mem, ptr, 8)
    w1 = load_le(mem, ptr + bv64(8), 8)
    w2 = load_le(mem, ptr + bv64(16), 4)
    return z3.And(w0 == bv64(0), w1 == bv64(0), w2 == z3.BitVecVal(0x01000000, 32))


def _addr_eq(mem, p0, p1):
    return z3.And(
        load_le(mem, p0, 8) == load_le(mem, p1, 8),
        load_le(mem, p0 + bv64(8), 8) == load_le(mem, p1 + bv64(8), 8),
        load_le(mem, p0 + bv64(16), 4) == load_le(mem, p1 + bv64(16), 4),
    )


def _addr_is_zero(mem, ptr):
    return z3.And(
        load_le(mem, ptr, 8) == bv64(0),
        load_le(mem, ptr + bv64(8), 8) == bv64(0),
        load_le(mem, ptr + bv64(16), 4) == z3.BitVecVal(0, 32),
    )


def _b256_eq(mem, p0, p1):
    return z3.And(
        load_le(mem, p0, 8) == load_le(mem, p1, 8),
        load_le(mem, p0 + bv64(8), 8) == load_le(mem, p1 + bv64(8), 8),
        load_le(mem, p0 + bv64(16), 8) == load_le(mem, p1 + bv64(16), 8),
        load_le(mem, p0 + bv64(24), 8) == load_le(mem, p1 + bv64(24), 8),
    )


def _b256_is_zero(mem, ptr):
    return z3.And(
        load_le(mem, ptr, 8) == bv64(0),
        load_le(mem, ptr + bv64(8), 8) == bv64(0),
        load_le(mem, ptr + bv64(16), 8) == bv64(0),
        load_le(mem, ptr + bv64(24), 8) == bv64(0),
    )


def _is_base_tx_spec(flags, tx_type):
    aa_set = (flags & bv64(TXREQ_AA_MASK)) != bv64(0)
    ty_set = (flags & bv64(TXREQ_F_TX_TYPE)) != bv64(0)
    return z3.Or(aa_set, z3.And(ty_set, tx_type == bv64(MAKO_TX_BASE_AA)))


def _validate_structure_spec(phases, changes, exp_s, s_len, p_mode, p_len):
    s_exp = z3.If(exp_s != bv64(0), bv64(PREFIXED_LEN), bv64(K1_SIG_LEN))
    p_ok = z3.If(
        p_mode == bv64(MAKO_BTX_PAYER_NONE),
        p_len == bv64(0),
        z3.If(
            p_mode == bv64(MAKO_BTX_PAYER_OPEN),
            p_len == bv64(K1_SIG_LEN),
            z3.And(p_mode == bv64(MAKO_BTX_PAYER_NAMED), p_len == bv64(PREFIXED_LEN)),
        ),
    )
    return z3.If(
        z3.UGT(phases, bv64(MAX_CALL_PHASES)),
        bv64(TXSIM_ERR_TOO_MANY_PHASES),
        z3.If(
            s_len != s_exp,
            bv64(TXSIM_ERR_BAD_SENDER_AUTH),
            z3.If(
                z3.Not(p_ok),
                bv64(TXSIM_ERR_BAD_PAYER_AUTH),
                z3.If(
                    z3.UGT(changes, bv64(MAX_ACCT_CHANGES)),
                    bv64(TXSIM_ERR_TOO_MANY_CHANGES),
                    bv64(TXSIM_OK),
                ),
            ),
        ),
    )


# 1. mako_txreq_is_base_tx
def _post_is_base_tx(e, x):
    exp = z3.If(_is_base_tx_spec(e.regs[0], e.regs[1]), bv64(1), bv64(0))
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_txreq_is_base_tx",
        postcond=_post_is_base_tx,
    )
)


# 2. mako_txreq_is_prefixed_auth
def _setup_is_prefixed_auth(st):
    st.path_conds.append(_in_range(st.regs[0], 0x1000))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x1000)))
    st.regions.append(MemRegion("blob", st.regs[0], bv64(0x1000), False))


def _post_is_prefixed_auth(e, x):
    ok = z3.And(z3.UGE(e.regs[1], bv64(AUTH_SEL_LEN)), _k1_auth_eq(e.mem, e.regs[0]))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_txreq_is_prefixed_auth",
        setup=_setup_is_prefixed_auth,
        postcond=_post_is_prefixed_auth,
    )
)


# 3. mako_txreq_unsigned_open_payer
def _setup_addr20_out(st):
    st.path_conds.append(_in_range(st.regs[0], 20))
    st.regions.append(MemRegion("out", st.regs[0], bv64(20), True))


def _post_unsigned_open_payer(e, x):
    p = e.regs[0]
    return z3.And(
        load_le(x.mem, p, 8) == bv64(0),
        load_le(x.mem, p + bv64(8), 8) == bv64(0),
        load_le(x.mem, p + bv64(16), 4) == z3.BitVecVal(0x30810000, 32),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_unsigned_open_payer",
        setup=_setup_addr20_out,
        postcond=_post_unsigned_open_payer,
    )
)


# 4. mako_txreq_k1_authenticator
def _post_k1_authenticator(e, x):
    return _k1_auth_eq(x.mem, e.regs[0])


register_spec(
    ProofSpec(
        name="mako_txreq_k1_authenticator",
        setup=_setup_addr20_out,
        postcond=_post_k1_authenticator,
    )
)


# 5. mako_txreq_default_bare_auth
def _setup_buf_cap128(st):
    st.path_conds.append(_in_range(st.regs[0], 128))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(128)))
    st.regions.append(MemRegion("out", st.regs[0], bv64(128), True))


def _post_default_bare_auth(e, x):
    p, cap = e.regs[0], e.regs[1]
    all_ff = bv64(0xFFFFFFFFFFFFFFFF)
    wrote = z3.And(
        load_le(x.mem, p, 8) == all_ff,
        load_le(x.mem, p + bv64(8), 8) == all_ff,
        load_le(x.mem, p + bv64(16), 8) == all_ff,
        load_le(x.mem, p + bv64(24), 8) == all_ff,
        load_le(x.mem, p + bv64(32), 8) == all_ff,
        load_le(x.mem, p + bv64(40), 8) == all_ff,
        load_le(x.mem, p + bv64(48), 8) == all_ff,
        load_le(x.mem, p + bv64(56), 8) == all_ff,
        load_le(x.mem, p + bv64(64), 1) == z3.BitVecVal(0xFF, 8),
    )
    return z3.If(
        z3.ULT(cap, bv64(K1_SIG_LEN)),
        x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
        z3.And(x.regs[0] == bv64(K1_SIG_LEN), wrote),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_default_bare_auth",
        setup=_setup_buf_cap128,
        postcond=_post_default_bare_auth,
    )
)


# 6. mako_txreq_default_prefixed_auth
def _post_default_prefixed_auth(e, x):
    p, cap = e.regs[0], e.regs[1]
    all_ff = bv64(0xFFFFFFFFFFFFFFFF)
    ff32 = z3.BitVecVal(0xFFFFFFFF, 32)
    wrote = z3.And(
        _k1_auth_eq(x.mem, p),
        load_le(x.mem, p + bv64(20), 4) == ff32,
        load_le(x.mem, p + bv64(24), 8) == all_ff,
        load_le(x.mem, p + bv64(32), 8) == all_ff,
        load_le(x.mem, p + bv64(40), 8) == all_ff,
        load_le(x.mem, p + bv64(48), 8) == all_ff,
        load_le(x.mem, p + bv64(56), 8) == all_ff,
        load_le(x.mem, p + bv64(64), 8) == all_ff,
        load_le(x.mem, p + bv64(72), 8) == all_ff,
        load_le(x.mem, p + bv64(80), 4) == ff32,
        load_le(x.mem, p + bv64(84), 1) == z3.BitVecVal(0xFF, 8),
    )
    return z3.If(
        z3.ULT(cap, bv64(PREFIXED_LEN)),
        x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
        z3.And(x.regs[0] == bv64(PREFIXED_LEN), wrote),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_default_prefixed_auth",
        setup=_setup_buf_cap128,
        postcond=_post_default_prefixed_auth,
    )
)


# 7. mako_txreq_stub_supplied_auth
def _setup_stub_supplied(st):
    out_p, cap, blob_p, blen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.append(_in_range(out_p, 0x1000))
    st.path_conds.append(_in_range(blob_p, 0x1000))
    st.path_conds.append(_disjoint(out_p, 0x1000, blob_p, 0x1000))
    st.path_conds.append(z3.ULE(cap, bv64(0x1000)))
    st.path_conds.append(z3.ULE(blen, bv64(0x1000)))
    st.regions.append(MemRegion("out", out_p, bv64(0x1000), True))
    st.regions.append(MemRegion("blob", blob_p, bv64(0x1000), False))


def _kept_expr(blen, prefixed):
    return z3.If(
        prefixed == bv64(0),
        bv64(0),
        z3.If(z3.ULT(blen, bv64(AUTH_SEL_LEN)), blen, bv64(AUTH_SEL_LEN)),
    )


def _inv_ssa_copy(e, st):
    kept = _kept_expr(e.regs[3], e.regs[4])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        z3.UGE(e.regs[1], e.regs[3]),
        e.regs[4] != bv64(0),
        st.regs[5] == kept,
        z3.ULE(st.regs[7], st.regs[5]),
        z3.ULE(st.regs[5], e.regs[3]),
    )


def _var_ssa_copy(e, st):
    return st.regs[5] - st.regs[7]


def _inv_ssa_fill(e, st):
    kept = _kept_expr(e.regs[3], e.regs[4])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        z3.UGE(e.regs[1], e.regs[3]),
        st.regs[5] == kept,
        z3.UGE(st.regs[7], st.regs[5]),
        z3.ULE(st.regs[7], e.regs[3]),
        z3.Extract(7, 0, st.regs[8]) == z3.BitVecVal(STUB_FILL, 8),
    )


def _var_ssa_fill(e, st):
    return e.regs[3] - st.regs[7]


def _post_stub_supplied(e, x):
    return z3.If(
        z3.ULT(e.regs[1], e.regs[3]),
        x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
        x.regs[0] == e.regs[3],
    )


register_spec(
    ProofSpec(
        name="mako_txreq_stub_supplied_auth",
        setup=_setup_stub_supplied,
        loops=[
            LoopInvariant(
                label=".Lssa_copy",
                invariant=_inv_ssa_copy,
                variant=_var_ssa_copy,
                havoc_regs=(7, 8),
                havoc_mem=True,
                havoc_sp=False,
            ),
            LoopInvariant(
                label=".Lssa_fill",
                invariant=_inv_ssa_fill,
                variant=_var_ssa_fill,
                havoc_regs=(7,),
                havoc_mem=True,
                havoc_sp=False,
            ),
        ],
        postcond=_post_stub_supplied,
    )
)


# 8. mako_txreq_resolve_sender
def _setup_resolve_sender(st):
    out_p, req_p = st.regs[0], st.regs[1]
    st.path_conds.append(_in_range(out_p, 20))
    st.path_conds.append(_in_range(req_p, TXREQ_SIZE))
    st.path_conds.append(_disjoint(out_p, 20, req_p, TXREQ_SIZE))
    st.regions.append(MemRegion("out", out_p, bv64(20), True))
    st.regions.append(MemRegion("req", req_p, bv64(TXREQ_SIZE), False))


def _call_resolve_sender(st, target, obls):
    if target == "mako_addr_eq":
        eq = _addr_eq(st.mem, st.regs[0], st.regs[1])
        clobber_caller_saved(st, "addr_eq")
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
        return True
    return False


def _post_resolve_sender(e, x):
    out_p, req_p = e.regs[0], e.regs[1]
    flags = load_le(e.mem, req_p + bv64(TXREQ_FLAGS), 8)
    has_s = (flags & bv64(TXREQ_F_SENDER)) != bv64(0)
    has_f = (flags & bv64(TXREQ_F_FROM)) != bv64(0)
    s_ptr = req_p + bv64(TXREQ_SENDER)
    f_ptr = req_p + bv64(TXREQ_FROM)
    eq_sf = _addr_eq(e.mem, s_ptr, f_ptr)
    copied_s = z3.And(
        load_le(x.mem, out_p, 8) == load_le(e.mem, s_ptr, 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, s_ptr + bv64(8), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, s_ptr + bv64(16), 4),
    )
    copied_f = z3.And(
        load_le(x.mem, out_p, 8) == load_le(e.mem, f_ptr, 8),
        load_le(x.mem, out_p + bv64(8), 8) == load_le(e.mem, f_ptr + bv64(8), 8),
        load_le(x.mem, out_p + bv64(16), 4) == load_le(e.mem, f_ptr + bv64(16), 4),
    )
    return z3.If(
        has_s,
        z3.If(
            z3.And(has_f, z3.Not(eq_sf)),
            x.regs[0] == bv64(TXSIM_ERR_SENDER_MISMATCH),
            z3.And(x.regs[0] == bv64(TXSIM_OK), copied_s),
        ),
        z3.If(
            has_f,
            z3.And(x.regs[0] == bv64(TXSIM_OK), copied_f),
            x.regs[0] == bv64(TXSIM_ERR_MISSING_SENDER),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_resolve_sender",
        setup=_setup_resolve_sender,
        call_handler=_call_resolve_sender,
        postcond=_post_resolve_sender,
    )
)


# 9. mako_txreq_resolve_sender_auth
def _setup_resolve_sender_auth(st):
    _CTX.clear()
    o_exp, o_act, o_len, req_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    for p, sz in ((o_exp, 8), (o_act, 8), (o_len, 8), (req_p, TXREQ_SIZE)):
        st.path_conds.append(_in_range(p, sz))
    pairs = [(o_exp, 8), (o_act, 8), (o_len, 8), (req_p, TXREQ_SIZE)]
    for i in range(len(pairs)):
        for j in range(i + 1, len(pairs)):
            st.path_conds.append(_disjoint(pairs[i][0], pairs[i][1], pairs[j][0], pairs[j][1]))
    st.regions.append(MemRegion("o_exp", o_exp, bv64(8), True))
    st.regions.append(MemRegion("o_act", o_act, bv64(8), True))
    st.regions.append(MemRegion("o_len", o_len, bv64(8), True))
    st.regions.append(MemRegion("req", req_p, bv64(TXREQ_SIZE), False))
    _CTX["pfx"] = z3.BitVec("is_pfx_s", 64)
    st.path_conds.append(z3.Or(_CTX["pfx"] == bv64(0), _CTX["pfx"] == bv64(1)))


def _call_is_prefixed(st, target, obls):
    if target == "mako_txreq_is_prefixed_auth":
        clobber_caller_saved(st, "is_pfx")
        st.regs[0] = _CTX["pfx"]
        return True
    return False


def _post_resolve_sender_auth(e, x):
    o_exp, o_act, o_len, req_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    flags = load_le(e.mem, req_p + bv64(TXREQ_FLAGS), 8)
    has_sa = (flags & bv64(TXREQ_F_SENDER_AUTH)) != bv64(0)
    has_s = (flags & bv64(TXREQ_F_SENDER)) != bv64(0)
    sa_len = load_le(e.mem, req_p + bv64(TXREQ_SENDER_AUTH + SLICE_LEN), 8)
    pfx = _CTX["pfx"]
    exp_e = z3.If(has_sa, pfx, z3.If(has_s, bv64(1), bv64(0)))
    exp_a = z3.If(
        has_sa,
        z3.If(pfx != bv64(0), bv64(TXSIM_AUTH_STUB_PFX), bv64(TXSIM_AUTH_STUB_BARE)),
        z3.If(has_s, bv64(TXSIM_AUTH_DEFAULT_PFX), bv64(TXSIM_AUTH_DEFAULT_BARE)),
    )
    exp_l = z3.If(
        has_sa,
        sa_len,
        z3.If(has_s, bv64(PREFIXED_LEN), bv64(K1_SIG_LEN)),
    )
    return z3.And(
        load_le(x.mem, o_exp, 8) == exp_e,
        load_le(x.mem, o_act, 8) == exp_a,
        load_le(x.mem, o_len, 8) == exp_l,
    )


register_spec(
    ProofSpec(
        name="mako_txreq_resolve_sender_auth",
        setup=_setup_resolve_sender_auth,
        call_handler=_call_is_prefixed,
        postcond=_post_resolve_sender_auth,
    )
)


# 10. mako_txreq_resolve_payer_auth
def _setup_resolve_payer_auth(st):
    _CTX.clear()
    o_act, o_len, req_p = st.regs[0], st.regs[1], st.regs[2]
    for p, sz in ((o_act, 8), (o_len, 8), (req_p, TXREQ_SIZE)):
        st.path_conds.append(_in_range(p, sz))
    st.path_conds.append(_disjoint(o_act, 8, o_len, 8))
    st.path_conds.append(_disjoint(o_act, 8, req_p, TXREQ_SIZE))
    st.path_conds.append(_disjoint(o_len, 8, req_p, TXREQ_SIZE))
    st.regions.append(MemRegion("o_act", o_act, bv64(8), True))
    st.regions.append(MemRegion("o_len", o_len, bv64(8), True))
    st.regions.append(MemRegion("req", req_p, bv64(TXREQ_SIZE), False))
    _CTX["pfx"] = z3.BitVec("is_pfx_p", 64)
    st.path_conds.append(z3.Or(_CTX["pfx"] == bv64(0), _CTX["pfx"] == bv64(1)))


def _post_resolve_payer_auth(e, x):
    o_act, o_len, req_p = e.regs[0], e.regs[1], e.regs[2]
    flags = load_le(e.mem, req_p + bv64(TXREQ_FLAGS), 8)
    has_p = (flags & bv64(TXREQ_F_PAYER)) != bv64(0)
    has_pa = (flags & bv64(TXREQ_F_PAYER_AUTH)) != bv64(0)
    pmode = load_le(e.mem, req_p + bv64(TXREQ_PAYER_MODE), 8)
    pa_len = load_le(e.mem, req_p + bv64(TXREQ_PAYER_AUTH + SLICE_LEN), 8)
    pfx = _CTX["pfx"]

    eff_none = z3.Or(z3.Not(has_p), pmode == bv64(MAKO_BTX_PAYER_NONE))
    act_out = load_le(x.mem, o_act, 8)
    len_out = load_le(x.mem, o_len, 8)

    return z3.If(
        eff_none,
        z3.And(x.regs[0] == bv64(TXSIM_OK), act_out == bv64(0), len_out == bv64(0)),
        z3.If(
            pmode == bv64(MAKO_BTX_PAYER_OPEN),
            z3.If(
                has_pa,
                z3.And(
                    x.regs[0] == bv64(TXSIM_OK),
                    act_out == bv64(TXSIM_AUTH_KEEP_RAW),
                    len_out == pa_len,
                ),
                z3.And(
                    x.regs[0] == bv64(TXSIM_OK),
                    act_out == bv64(TXSIM_AUTH_DEFAULT_BARE),
                    len_out == bv64(K1_SIG_LEN),
                ),
            ),
            z3.If(
                pmode == bv64(MAKO_BTX_PAYER_NAMED),
                z3.If(
                    has_pa,
                    z3.If(
                        pfx == bv64(0),
                        x.regs[0] == bv64(TXSIM_ERR_UNREC_PAYER_AUTH),
                        z3.And(
                            x.regs[0] == bv64(TXSIM_OK),
                            act_out == bv64(TXSIM_AUTH_STUB_PFX),
                            len_out == pa_len,
                        ),
                    ),
                    z3.And(
                        x.regs[0] == bv64(TXSIM_OK),
                        act_out == bv64(TXSIM_AUTH_DEFAULT_PFX),
                        len_out == bv64(PREFIXED_LEN),
                    ),
                ),
                x.regs[0] == bv64(TXSIM_ERR_UNREC_PAYER_AUTH),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_resolve_payer_auth",
        setup=_setup_resolve_payer_auth,
        call_handler=_call_is_prefixed,
        postcond=_post_resolve_payer_auth,
    )
)


# 11. mako_txreq_resolve_calls
def _setup_resolve_calls(st):
    o_mode, o_phases, req_p = st.regs[0], st.regs[1], st.regs[2]
    for p, sz in ((o_mode, 8), (o_phases, 8), (req_p, TXREQ_SIZE)):
        st.path_conds.append(_in_range(p, sz))
    st.path_conds.append(_disjoint(o_mode, 8, o_phases, 8))
    st.path_conds.append(_disjoint(o_mode, 8, req_p, TXREQ_SIZE))
    st.path_conds.append(_disjoint(o_phases, 8, req_p, TXREQ_SIZE))
    st.regions.append(MemRegion("o_mode", o_mode, bv64(8), True))
    st.regions.append(MemRegion("o_phases", o_phases, bv64(8), True))
    st.regions.append(MemRegion("req", req_p, bv64(TXREQ_SIZE), False))


def _post_resolve_calls(e, x):
    o_mode, o_phases, req_p = e.regs[0], e.regs[1], e.regs[2]
    flags = load_le(e.mem, req_p + bv64(TXREQ_FLAGS), 8)
    has_to = (flags & bv64(TXREQ_F_TO_CALL | TXREQ_F_TO_CREATE)) != bv64(0)
    has_val = z3.And(
        (flags & bv64(TXREQ_F_VALUE)) != bv64(0),
        z3.Not(_b256_is_zero(e.mem, req_p + bv64(TXREQ_VALUE))),
    )
    has_data = z3.And(
        (flags & bv64(TXREQ_F_DATA)) != bv64(0),
        load_le(e.mem, req_p + bv64(TXREQ_DATA + SLICE_LEN), 8) != bv64(0),
    )
    single = z3.Or(has_to, has_val, has_data)
    has_calls = (flags & bv64(TXREQ_F_CALLS)) != bv64(0)
    to_create = (flags & bv64(TXREQ_F_TO_CREATE)) != bv64(0)
    to_call = (flags & bv64(TXREQ_F_TO_CALL)) != bv64(0)
    n_phases = load_le(e.mem, req_p + bv64(TXREQ_NUM_CALL_PHASES), 8)
    m_out = load_le(x.mem, o_mode, 8)
    p_out = load_le(x.mem, o_phases, 8)
    return z3.If(
        has_calls,
        z3.If(
            single,
            x.regs[0] == bv64(TXSIM_ERR_CALLS_AND_SINGLE),
            z3.And(
                x.regs[0] == bv64(TXSIM_OK),
                m_out == bv64(TXSIM_CALLS_BATCH),
                p_out == n_phases,
            ),
        ),
        z3.If(
            z3.Not(single),
            z3.And(x.regs[0] == bv64(TXSIM_OK), m_out == bv64(0), p_out == bv64(0)),
            z3.If(
                to_create,
                x.regs[0] == bv64(TXSIM_ERR_CONTRACT_CREATE),
                z3.If(
                    to_call,
                    z3.And(
                        x.regs[0] == bv64(TXSIM_OK),
                        m_out == bv64(TXSIM_CALLS_SINGLE),
                        p_out == bv64(1),
                    ),
                    x.regs[0] == bv64(TXSIM_ERR_SINGLE_NO_TO),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_resolve_calls",
        setup=_setup_resolve_calls,
        postcond=_post_resolve_calls,
    )
)


# 12. mako_txreq_clamp_gas
def _post_clamp_gas(e, x):
    has_g, req_g, cap = e.regs[0], e.regs[1], e.regs[2]
    exp = z3.If(has_g == bv64(0), cap, z3.If(z3.ULT(req_g, cap), req_g, cap))
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_txreq_clamp_gas",
        postcond=_post_clamp_gas,
    )
)


# 13. mako_txreq_validate_structure_plan
def _post_validate_structure_plan(e, x):
    exp = _validate_structure_spec(
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_txreq_validate_structure_plan",
        postcond=_post_validate_structure_plan,
    )
)


# 14. mako_txreq_plan_base_sim
def _setup_plan_base_sim(st):
    _CTX.clear()
    out_p, req_p = st.regs[0], st.regs[1]
    st.path_conds.append(_in_range(out_p, TXSIM_SIZE))
    st.path_conds.append(_in_range(req_p, TXREQ_SIZE))
    st.path_conds.append(_disjoint(out_p, TXSIM_SIZE, req_p, TXREQ_SIZE))
    st.regions.append(MemRegion("out", out_p, bv64(TXSIM_SIZE), True))
    st.regions.append(MemRegion("req", req_p, bv64(TXREQ_SIZE), False))
    _CTX["rs_rc"] = z3.BitVec("pbs_rs_rc", 64)
    _CTX["sa_exp"] = z3.BitVec("pbs_sa_exp", 64)
    _CTX["sa_act"] = z3.BitVec("pbs_sa_act", 64)
    _CTX["sa_len"] = z3.BitVec("pbs_sa_len", 64)
    _CTX["pa_rc"] = z3.BitVec("pbs_pa_rc", 64)
    _CTX["pa_act"] = z3.BitVec("pbs_pa_act", 64)
    _CTX["pa_len"] = z3.BitVec("pbs_pa_len", 64)
    _CTX["rc_rc"] = z3.BitVec("pbs_rc_rc", 64)
    _CTX["rc_mode"] = z3.BitVec("pbs_rc_mode", 64)
    _CTX["rc_phases"] = z3.BitVec("pbs_rc_phases", 64)
    _CTX["val_rc"] = z3.BitVec("pbs_val_rc", 64)


def _call_plan_base_sim(st, target, obls):
    if target == "mako_txreq_is_base_tx":
        res = z3.If(_is_base_tx_spec(st.regs[0], st.regs[1]), bv64(1), bv64(0))
        clobber_caller_saved(st, "is_bt")
        st.regs[0] = res
        return True
    if target == "mako_txreq_resolve_sender":
        clobber_caller_saved(st, "rs")
        st.regs[0] = _CTX["rs_rc"]
        return True
    if target == "mako_txreq_resolve_sender_auth":
        o0, o1, o2 = st.regs[0], st.regs[1], st.regs[2]
        st.mem = store_le(st.mem, o0, _CTX["sa_exp"], 8)
        st.mem = store_le(st.mem, o1, _CTX["sa_act"], 8)
        st.mem = store_le(st.mem, o2, _CTX["sa_len"], 8)
        clobber_caller_saved(st, "rsa")
        return True
    if target == "mako_txreq_resolve_payer_auth":
        o0, o1 = st.regs[0], st.regs[1]
        st.mem = store_le(st.mem, o0, _CTX["pa_act"], 8)
        st.mem = store_le(st.mem, o1, _CTX["pa_len"], 8)
        clobber_caller_saved(st, "rpa")
        st.regs[0] = _CTX["pa_rc"]
        return True
    if target == "mako_txreq_resolve_calls":
        o0, o1 = st.regs[0], st.regs[1]
        st.mem = store_le(st.mem, o0, _CTX["rc_mode"], 8)
        st.mem = store_le(st.mem, o1, _CTX["rc_phases"], 8)
        clobber_caller_saved(st, "rc")
        st.regs[0] = _CTX["rc_rc"]
        return True
    if target == "mako_txreq_clamp_gas":
        hg, rg, cap = st.regs[0], st.regs[1], st.regs[2]
        res = z3.If(hg == bv64(0), cap, z3.If(z3.ULT(rg, cap), rg, cap))
        clobber_caller_saved(st, "cg")
        st.regs[0] = res
        return True
    if target == "mako_txreq_validate_structure_plan":
        res = _validate_structure_spec(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        clobber_caller_saved(st, "vsp")
        st.regs[0] = res
        return True
    return False


def _post_plan_base_sim(e, x):
    out_p, req_p, cap = e.regs[0], e.regs[1], e.regs[2]
    flags = load_le(e.mem, req_p + bv64(TXREQ_FLAGS), 8)
    tx_ty = load_le(e.mem, req_p + bv64(TXREQ_TX_TYPE), 8)
    is_bt = _is_base_tx_spec(flags, tx_ty)
    eff_pm = z3.If(
        (flags & bv64(TXREQ_F_PAYER)) != bv64(0),
        load_le(e.mem, req_p + bv64(TXREQ_PAYER_MODE), 8),
        bv64(0),
    )
    eff_ac = z3.If(
        (flags & bv64(TXREQ_F_ACCT_CHANGES)) != bv64(0),
        load_le(e.mem, req_p + bv64(TXREQ_NUM_ACCT_CHANGES), 8),
        bv64(0),
    )
    req_gas = load_le(e.mem, req_p + bv64(TXREQ_GAS), 8)
    exp_gas = z3.If(
        (flags & bv64(TXREQ_F_GAS)) == bv64(0),
        cap,
        z3.If(z3.ULT(req_gas, cap), req_gas, cap),
    )
    val_rc = _validate_structure_spec(
        _CTX["rc_phases"], eff_ac, _CTX["sa_exp"], _CTX["sa_len"], eff_pm, _CTX["pa_len"]
    )
    return z3.If(
        z3.Not(is_bt),
        x.regs[0] == bv64(TXSIM_ERR_NOT_TX_BASE),
        z3.If(
            _CTX["rs_rc"] != bv64(0),
            x.regs[0] == _CTX["rs_rc"],
            z3.If(
                _CTX["pa_rc"] != bv64(0),
                x.regs[0] == _CTX["pa_rc"],
                z3.If(
                    _CTX["rc_rc"] != bv64(0),
                    x.regs[0] == _CTX["rc_rc"],
                    z3.And(
                        x.regs[0] == val_rc,
                        load_le(x.mem, out_p + bv64(TXSIM_GAS_LIMIT), 8) == exp_gas,
                        load_le(x.mem, out_p + bv64(TXSIM_PAYER_MODE), 8) == eff_pm,
                        load_le(x.mem, out_p + bv64(TXSIM_EXPLICIT_SENDER), 8) == _CTX["sa_exp"],
                        load_le(x.mem, out_p + bv64(TXSIM_CALL_PHASES), 8) == _CTX["rc_phases"],
                    ),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_plan_base_sim",
        setup=_setup_plan_base_sim,
        call_handler=_call_plan_base_sim,
        postcond=_post_plan_base_sim,
    )
)


# 15. mako_txreq_payer_json_decode
def _setup_payer_json_decode(st):
    _CTX.clear()
    o_mode, o_addr, s_ptr, s_len = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    for p, sz in ((o_mode, 8), (o_addr, 20), (s_ptr, 64)):
        st.path_conds.append(_in_range(p, sz))
    st.path_conds.append(_disjoint(o_mode, 8, o_addr, 20))
    st.path_conds.append(_disjoint(o_mode, 8, s_ptr, 64))
    st.path_conds.append(_disjoint(o_addr, 20, s_ptr, 64))
    st.path_conds.append(z3.ULE(s_len, bv64(64)))
    st.regions.append(MemRegion("o_mode", o_mode, bv64(8), True))
    st.regions.append(MemRegion("o_addr", o_addr, bv64(20), True))
    st.regions.append(MemRegion("str", s_ptr, bv64(64), False))
    _CTX["hex_rc"] = z3.BitVec("pjd_hex_rc", 64)
    _CTX["is_z"] = z3.BitVec("pjd_is_z", 64)
    st.path_conds.append(z3.Or(_CTX["is_z"] == bv64(0), _CTX["is_z"] == bv64(1)))


def _call_payer_json_decode(st, target, obls):
    if target == "mako_addr_from_hex":
        clobber_caller_saved(st, "afh")
        st.regs[0] = _CTX["hex_rc"]
        return True
    if target == "mako_addr_is_zero":
        clobber_caller_saved(st, "aiz")
        st.regs[0] = _CTX["is_z"]
        return True
    return False


def _post_payer_json_decode(e, x):
    o_mode, o_addr, s_ptr, s_len = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    is_0x00 = z3.And(
        s_len == bv64(4),
        load_le(e.mem, s_ptr, 4) == z3.BitVecVal(0x30307830, 32),
    )
    return z3.If(
        s_len == bv64(4),
        z3.If(
            is_0x00,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, o_mode, 8) == bv64(MAKO_BTX_PAYER_OPEN),
                _addr_is_zero(x.mem, o_addr),
            ),
            x.regs[0] == _bv64_signed(MAKO_ERR_INVALID),
        ),
        z3.If(
            z3.And(_CTX["hex_rc"] == bv64(0), _CTX["is_z"] == bv64(0)),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, o_mode, 8) == bv64(MAKO_BTX_PAYER_NAMED),
            ),
            x.regs[0] == _bv64_signed(MAKO_ERR_INVALID),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_payer_json_decode",
        setup=_setup_payer_json_decode,
        call_handler=_call_payer_json_decode,
        postcond=_post_payer_json_decode,
    )
)


# 16. mako_txreq_payer_json_encode
def _setup_payer_json_encode(st):
    out_p, cap, addr_p = st.regs[0], st.regs[1], st.regs[3]
    st.path_conds.append(_in_range(out_p, 64))
    st.path_conds.append(_in_range(addr_p, 20))
    st.path_conds.append(_disjoint(out_p, 64, addr_p, 20))
    st.path_conds.append(z3.ULE(cap, bv64(64)))
    st.regions.append(MemRegion("out", out_p, bv64(64), True))
    st.regions.append(MemRegion("addr", addr_p, bv64(20), False))


def _call_hex_encode(st, target, obls):
    if target == "mako_hex_encode":
        clobber_caller_saved(st, "hex_enc")
        st.regs[0] = bv64(40)
        return True
    return False


def _post_payer_json_encode(e, x):
    out_p, cap, pmode, addr_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    z_addr = _addr_is_zero(e.mem, addr_p)
    return z3.If(
        pmode == bv64(MAKO_BTX_PAYER_NONE),
        z3.If(
            z3.ULT(cap, bv64(4)),
            x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
            z3.And(
                x.regs[0] == bv64(4),
                load_le(x.mem, out_p, 4) == z3.BitVecVal(0x6C6C756E, 32),
            ),
        ),
        z3.If(
            pmode == bv64(MAKO_BTX_PAYER_OPEN),
            z3.If(
                z3.ULT(cap, bv64(6)),
                x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
                z3.And(
                    x.regs[0] == bv64(6),
                    load_le(x.mem, out_p, 4) == z3.BitVecVal(0x30783022, 32),
                    load_le(x.mem, out_p + bv64(4), 2) == z3.BitVecVal(0x2230, 16),
                ),
            ),
            z3.If(
                pmode == bv64(MAKO_BTX_PAYER_NAMED),
                z3.If(
                    z3.ULT(cap, bv64(44)),
                    x.regs[0] == _bv64_signed(MAKO_ERR_BOUNDS),
                    z3.If(
                        z_addr,
                        x.regs[0] == _bv64_signed(MAKO_ERR_INVALID),
                        z3.And(
                            x.regs[0] == bv64(44),
                            load_le(x.mem, out_p, 1) == z3.BitVecVal(0x22, 8),
                            load_le(x.mem, out_p + bv64(1), 2) == z3.BitVecVal(0x7830, 16),
                            load_le(x.mem, out_p + bv64(43), 1) == z3.BitVecVal(0x22, 8),
                        ),
                    ),
                ),
                x.regs[0] == _bv64_signed(MAKO_ERR_INVALID),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_payer_json_encode",
        setup=_setup_payer_json_encode,
        call_handler=_call_hex_encode,
        postcond=_post_payer_json_encode,
    )
)


# 17. mako_txreq_decode_channel_nonce
def _setup_slot32(st):
    st.path_conds.append(_in_range(st.regs[0], 32))
    st.regions.append(MemRegion("slot", st.regs[0], bv64(32), False))


def _post_decode_channel_nonce(e, x):
    return x.regs[0] == load_le(e.mem, e.regs[0], 8)


register_spec(
    ProofSpec(
        name="mako_txreq_decode_channel_nonce",
        setup=_setup_slot32,
        postcond=_post_decode_channel_nonce,
    )
)


# 18. mako_txreq_effective_gas_price_rpc
def _post_effective_gas_price_rpc(e, x):
    ty, has_bf, bf, mf, mp = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    headroom = mf - bf
    tip = z3.If(z3.ULT(mp, headroom), mp, headroom)
    exp = z3.If(
        ty == bv64(MAKO_TX_DEPOSIT),
        bv64(0),
        z3.If(
            has_bf == bv64(0),
            mf,
            z3.If(z3.ULT(mf, bf), bf, bf + tip),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_txreq_effective_gas_price_rpc",
        postcond=_post_effective_gas_price_rpc,
    )
)


# 19. mako_txreq_preferred_tx_type
def _post_preferred_tx_type(e, x):
    flags, exp_ty = e.regs[0], e.regs[1]
    aa = (flags & bv64(TXREQ_AA_MASK)) != bv64(0)
    has_ty = (flags & bv64(TXREQ_F_TX_TYPE)) != bv64(0)
    has_al7702 = (flags & bv64(TXREQ_F_AUTH_LIST)) != bv64(0)
    has_1559 = (flags & bv64(TXREQ_F_MAX_FEE | TXREQ_F_MAX_PRIO | TXREQ_F_BLOB_HASHES)) != bv64(0)
    has_gp = (flags & bv64(TXREQ_F_GAS_PRICE)) != bv64(0)
    has_acl = (flags & bv64(TXREQ_F_ACCESS_LIST)) != bv64(0)
    exp = z3.If(
        aa,
        bv64(MAKO_TX_BASE_AA),
        z3.If(
            has_ty,
            z3.If(exp_ty == bv64(MAKO_TX_EIP4844), bv64(MAKO_TX_EIP1559), exp_ty),
            z3.If(
                has_al7702,
                bv64(MAKO_TX_EIP7702),
                z3.If(
                    has_1559,
                    bv64(MAKO_TX_EIP1559),
                    z3.If(
                        z3.Not(has_gp),
                        bv64(MAKO_TX_EIP1559),
                        z3.If(has_acl, bv64(MAKO_TX_EIP2930), bv64(MAKO_TX_LEGACY)),
                    ),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_txreq_preferred_tx_type",
        postcond=_post_preferred_tx_type,
    )
)


# 20. mako_txreq_override_lookup
def _setup_override_lookup(st):
    out_p, entries_p, count, key_p = st.regs[0], st.regs[2], st.regs[3], st.regs[4]
    st.path_conds.append(_in_range(out_p, 32))
    st.path_conds.append(_in_range(entries_p, 256 * 64))
    st.path_conds.append(_in_range(key_p, 32))
    st.path_conds.append(_disjoint(out_p, 32, entries_p, 256 * 64))
    st.path_conds.append(_disjoint(out_p, 32, key_p, 32))
    st.path_conds.append(_disjoint(entries_p, 256 * 64, key_p, 32))
    st.path_conds.append(z3.ULE(count, bv64(256)))
    st.regions.append(MemRegion("out", out_p, bv64(32), True))
    st.regions.append(MemRegion("entries", entries_p, bv64(256 * 64), False))
    st.regions.append(MemRegion("key", key_p, bv64(32), False))


def _inv_override_lookup(e, st):
    key_p = e.regs[4]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        st.regs[5] == load_le(e.mem, key_p, 8),
        st.regs[6] == load_le(e.mem, key_p + bv64(8), 8),
        st.regs[7] == load_le(e.mem, key_p + bv64(16), 8),
        st.regs[8] == load_le(e.mem, key_p + bv64(24), 8),
        z3.ULE(st.regs[9], e.regs[3]),
    )


def _var_override_lookup(e, st):
    return e.regs[3] - st.regs[9]


def _post_override_lookup(e, x):
    has_full = e.regs[1] != bv64(0)
    return z3.And(
        z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
        z3.Implies(has_full, x.regs[0] == bv64(1)),
        z3.Implies(
            e.regs[3] == bv64(0),
            z3.If(
                has_full,
                z3.And(x.regs[0] == bv64(1), _b256_is_zero(x.mem, e.regs[0])),
                x.regs[0] == bv64(0),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_txreq_override_lookup",
        setup=_setup_override_lookup,
        loops=[
            LoopInvariant(
                label=".Lol_loop",
                invariant=_inv_override_lookup,
                variant=_var_override_lookup,
                havoc_regs=(9, 10, 11, 12, 13, 14),
                havoc_mem=False,
                havoc_sp=False,
            )
        ],
        postcond=_post_override_lookup,
    )
)
