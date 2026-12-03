"""Formal verification specs for src/common/primitives/sig.S.

Proves all 12 Ethereum ECDSA signature primitive functions:
EIP-155 v / y_parity / chain_id conversions, EIP-2 low-s validation &
normalization, 65B & EIP-2098 compact 64B wire codecs, and raw 64B pubkey -> Address.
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

SIG_R = 0
SIG_S = 32
SIG_Y_PARITY = 64
SIG_SIZE = 72


def _disjoint(a: z3.BitVecRef, alen: int, b: z3.BitVecRef, blen: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(alen), b), z3.ULE(b + bv64(blen), a))


# -- 1. mako_sig_is_valid_v --


def _svv_post(e, x):
    v = e.regs[0]
    ok = z3.Or(z3.ULE(v, bv64(1)), v == bv64(27), v == bv64(28), z3.UGE(v, bv64(35)))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_sig_is_valid_v", setup=lambda st: None, postcond=_svv_post))


# -- 2. mako_sig_normalize_v --


def _snv_post(e, x):
    v = e.regs[0]
    high = z3.Or(v == bv64(27), v == bv64(28), z3.UGE(v, bv64(35)))
    exp = z3.If(
        z3.ULE(v, bv64(1)),
        v,
        z3.If(high, (v ^ bv64(1)) & bv64(1), bv64(MAKO_ERR_INVALID)),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_sig_normalize_v", setup=lambda st: None, postcond=_snv_post))


# -- 3. mako_sig_to_eip155_v --


def _ste_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))
    st.path_conds.extend([z3.UGT(out, bv64(0x10000)), z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000))])


def _ste_post(e, x):
    out, yp, cid = e.regs[0], e.regs[1], e.regs[2]
    wide = z3.ZeroExt(2, cid) * z3.BitVecVal(2, 66) + z3.BitVecVal(35, 66) + z3.ZeroExt(2, yp)
    ovf = z3.UGT(wide, z3.BitVecVal((1 << 64) - 1, 66))
    return z3.If(
        z3.UGT(yp, bv64(1)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            ovf,
            x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, out, 8) == (cid << bv64(1)) + bv64(35) + yp,
            ),
        ),
    )


register_spec(ProofSpec(name="mako_sig_to_eip155_v", setup=_ste_setup, postcond=_ste_post))


# -- 4. mako_sig_eip155_chain_id --


def _sec_post(e, x):
    v = e.regs[0]
    exp = z3.If(z3.ULT(v, bv64(35)), bv64(MAKO_ERR_INVALID), z3.LShR(v - bv64(35), bv64(1)))
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_sig_eip155_chain_id", setup=lambda st: None, postcond=_sec_post))


# -- Shared U256/sig UFs --

UF_U256_ZERO = z3.Function("sig_u256_zero", z3.BitVecSort(64), z3.BitVecSort(64))
UF_U256_CMP = z3.Function("sig_u256_cmp", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_U256_SUB = z3.Function("sig_u256_sub", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_U256_TOBE = z3.Function("sig_u256_tobe", z3.BitVecSort(64), z3.BitVecSort(64))
UF_U256_FRBE = z3.Function("sig_u256_frbe", z3.BitVecSort(64), z3.BitVecSort(64))
UF_LOW_S = z3.Function("sig_is_low_s", z3.BitVecSort(64), z3.BitVecSort(64))
UF_VAL_RS = z3.Function(
    "sig_is_val_rs", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_NORM_V = z3.Function("sig_norm_v", z3.BitVecSort(64), z3.BitVecSort(64))
UF_KECCAK = z3.Function("sig_keccak", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _u256_sig_call(st, target, _obls):
    if target == "mako_u256_is_zero":
        r = UF_U256_ZERO(st.regs[0])
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_u256_cmp":
        r = UF_U256_CMP(st.regs[0], st.regs[1])
        st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_INVALID), r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_u256_sub":
        st.mem = store_le(st.mem, st.regs[0], UF_U256_SUB(st.regs[1], st.regs[2]), 8)
        st.regs[0] = bv64(0)
        return True
    if target == "mako_u256_to_be":
        st.mem = store_le(st.mem, st.regs[0], UF_U256_TOBE(st.regs[1]), 8)
        return True
    if target == "mako_u256_from_be":
        st.mem = store_le(st.mem, st.regs[0], UF_U256_FRBE(st.regs[1]), 8)
        st.mem = store_le(st.mem, st.regs[0] + bv64(24), UF_U256_FRBE(st.regs[1] + bv64(24)), 8)
        return True
    if target == "mako_sig_is_low_s":
        r = UF_LOW_S(st.regs[0])
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_sig_is_valid_rs":
        r = UF_VAL_RS(st.regs[0], st.regs[1], st.regs[2])
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_sig_normalize_v":
        r = UF_NORM_V(st.regs[0])
        st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_INVALID), r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_keccak256":
        h = UF_KECCAK(st.regs[1], st.regs[2])
        for i in range(4):
            st.mem = store_le(st.mem, st.regs[0] + bv64(8 * i), h + bv64(i), 8)
        return True
    return False


# -- 5. mako_sig_is_low_s --


def _sls_setup(st):
    s = st.regs[0]
    st.regions.append(MemRegion("s", s, bv64(32), writable=False))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(s, bv64(0x10000)),
            z3.ULT(s, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(s, 32, sp - bv64(256), 512),
        ]
    )


def _sls_post(e, x):
    s = e.regs[0]
    nh = e.sym_addrs["mako_secp256k1_n_half"]
    ok = z3.And(UF_U256_ZERO(s) == bv64(0), UF_U256_CMP(s, nh) != bv64(1))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_sig_is_low_s",
        setup=_sls_setup,
        call_handler=_u256_sig_call,
        postcond=_sls_post,
    )
)


# -- 6. mako_sig_is_valid_rs --


def _svr_setup(st):
    r, s = st.regs[0], st.regs[1]
    st.regions.extend(
        [MemRegion("r", r, bv64(32), writable=False), MemRegion("s", s, bv64(32), writable=False)]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(r, bv64(0x10000)),
            z3.ULT(r, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(s, bv64(0x10000)),
            z3.ULT(s, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(r, 32, sp - bv64(256), 512),
            _disjoint(s, 32, sp - bv64(256), 512),
        ]
    )


def _svr_post(e, x):
    r, s, low = e.regs[0], e.regs[1], e.regs[2]
    n_addr = e.sym_addrs["mako_secp256k1_n"]
    r_ok = z3.And(UF_U256_ZERO(r) == bv64(0), UF_U256_CMP(r, n_addr) == bv64(MAKO_ERR_INVALID))
    s_any = z3.And(UF_U256_ZERO(s) == bv64(0), UF_U256_CMP(s, n_addr) == bv64(MAKO_ERR_INVALID))
    exp = z3.If(
        z3.Not(r_ok),
        bv64(0),
        z3.If(low != bv64(0), UF_LOW_S(s), z3.If(s_any, bv64(1), bv64(0))),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_sig_is_valid_rs",
        setup=_svr_setup,
        call_handler=_u256_sig_call,
        postcond=_svr_post,
    )
)


# -- 7. mako_sig_normalize_s --


def _sns_setup(st):
    sig = st.regs[0]
    st.regions.append(MemRegion("sig", sig, bv64(SIG_SIZE), writable=True))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(sig, bv64(0x10000)),
            z3.ULT(sig, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(sig, SIG_SIZE, sp - bv64(256), 512),
        ]
    )


def _sns_post(e, x):
    sig = e.regs[0]
    yp = load_le(e.mem, sig + bv64(SIG_Y_PARITY), 8)
    valid = z3.And(
        z3.ULE(yp, bv64(1)),
        UF_VAL_RS(sig + bv64(SIG_R), sig + bv64(SIG_S), bv64(0)) == bv64(1),
    )
    low = UF_LOW_S(sig + bv64(SIG_S)) == bv64(1)
    n_addr = e.sym_addrs["mako_secp256k1_n"]
    return z3.If(
        z3.Not(valid),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.If(
            low,
            z3.And(
                x.regs[0] == bv64(0),
                load_le(x.mem, sig + bv64(SIG_Y_PARITY), 8) == yp,
            ),
            z3.And(
                x.regs[0] == bv64(1),
                load_le(x.mem, sig + bv64(SIG_Y_PARITY), 8) == (yp ^ bv64(1)),
                load_le(x.mem, sig + bv64(SIG_S), 8) == UF_U256_SUB(n_addr, sig + bv64(SIG_S)),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sig_normalize_s",
        setup=_sns_setup,
        call_handler=_u256_sig_call,
        postcond=_sns_post,
    )
)


# -- 8. mako_sig_encode_65 --


def _se65_setup(st):
    out, sig = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(65), writable=True),
            MemRegion("sig", sig, bv64(SIG_SIZE), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(sig, bv64(0x10000)),
            z3.ULT(sig, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 65, sig, SIG_SIZE),
            _disjoint(out, 65, sp - bv64(256), 512),
            _disjoint(sig, SIG_SIZE, sp - bv64(256), 512),
        ]
    )


def _se65_post(e, x):
    out, sig, elec = e.regs[0], e.regs[1], e.regs[2]
    yp = load_le(e.mem, sig + bv64(SIG_Y_PARITY), 8)
    v_exp = z3.Extract(7, 0, z3.If(elec != bv64(0), yp + bv64(27), yp))
    return z3.If(
        z3.UGT(yp, bv64(1)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out, 8) == UF_U256_TOBE(sig + bv64(SIG_R)),
            load_le(x.mem, out + bv64(32), 8) == UF_U256_TOBE(sig + bv64(SIG_S)),
            load_le(x.mem, out + bv64(64), 1) == v_exp,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sig_encode_65",
        setup=_se65_setup,
        call_handler=_u256_sig_call,
        postcond=_se65_post,
    )
)


# -- 9. mako_sig_decode_65 --


def _sd65_setup(st):
    out, inp = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(SIG_SIZE), writable=True),
            MemRegion("inp", inp, bv64(65), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(inp, bv64(0x10000)),
            z3.ULT(inp, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, SIG_SIZE, inp, 65),
            _disjoint(out, SIG_SIZE, sp - bv64(256), 512),
            _disjoint(inp, 65, sp - bv64(256), 512),
        ]
    )


def _sd65_post(e, x):
    out, inp = e.regs[0], e.regs[1]
    v = z3.ZeroExt(56, load_le(e.mem, inp + bv64(64), 1))
    p = UF_NORM_V(v)
    return z3.If(
        p == bv64(MAKO_ERR_INVALID),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out + bv64(SIG_R), 8) == UF_U256_FRBE(inp),
            load_le(x.mem, out + bv64(SIG_S), 8) == UF_U256_FRBE(inp + bv64(32)),
            load_le(x.mem, out + bv64(SIG_Y_PARITY), 8) == p,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sig_decode_65",
        setup=_sd65_setup,
        call_handler=_u256_sig_call,
        postcond=_sd65_post,
    )
)


# -- 10. mako_sig_encode_erc2098 --


def _se98_setup(st):
    out, sig = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(64), writable=True),
            MemRegion("sig", sig, bv64(SIG_SIZE), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(sig, bv64(0x10000)),
            z3.ULT(sig, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 64, sig, SIG_SIZE),
            _disjoint(out, 64, sp - bv64(256), 512),
            _disjoint(sig, SIG_SIZE, sp - bv64(256), 512),
        ]
    )


def _se98_post(e, x):
    out, sig = e.regs[0], e.regs[1]
    yp = load_le(e.mem, sig + bv64(SIG_Y_PARITY), 8)
    ok = z3.And(
        z3.ULE(yp, bv64(1)),
        UF_VAL_RS(sig + bv64(SIG_R), sig + bv64(SIG_S), bv64(1)) == bv64(1),
    )
    s_b0 = z3.Extract(7, 0, UF_U256_TOBE(sig + bv64(SIG_S)))
    yp_bit = z3.Extract(7, 0, yp << bv64(7))
    return z3.If(
        z3.Not(ok),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, out, 8) == UF_U256_TOBE(sig + bv64(SIG_R)),
            load_le(x.mem, out + bv64(32), 1) == (s_b0 | yp_bit),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sig_encode_erc2098",
        setup=_se98_setup,
        call_handler=_u256_sig_call,
        postcond=_se98_post,
    )
)


# -- 11. mako_sig_decode_erc2098 --


def _sd98_setup(st):
    out, inp = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(SIG_SIZE), writable=True),
            MemRegion("inp", inp, bv64(64), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(inp, bv64(0x10000)),
            z3.ULT(inp, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, SIG_SIZE, inp, 64),
            _disjoint(out, SIG_SIZE, sp - bv64(256), 512),
            _disjoint(inp, 64, sp - bv64(256), 512),
        ]
    )


def _sd98_post(e, x):
    out, inp = e.regs[0], e.regs[1]
    b32 = z3.ZeroExt(56, load_le(e.mem, inp + bv64(32), 1))
    s_top = UF_U256_FRBE(inp + bv64(56)) & bv64(0x7FFFFFFFFFFFFFFF)
    return z3.And(
        x.regs[0] == bv64(MAKO_OK),
        load_le(x.mem, out + bv64(SIG_R), 8) == UF_U256_FRBE(inp),
        load_le(x.mem, out + bv64(SIG_S), 8) == UF_U256_FRBE(inp + bv64(32)),
        load_le(x.mem, out + bv64(SIG_S + 24), 8) == s_top,
        load_le(x.mem, out + bv64(SIG_Y_PARITY), 8) == z3.LShR(b32, bv64(7)),
    )


register_spec(
    ProofSpec(
        name="mako_sig_decode_erc2098",
        setup=_sd98_setup,
        call_handler=_u256_sig_call,
        postcond=_sd98_post,
    )
)


# -- 12. mako_sig_pubkey_to_addr --


def _p2a_setup(st):
    out, pub = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(20), writable=True),
            MemRegion("pub", pub, bv64(64), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(pub, bv64(0x10000)),
            z3.ULT(pub, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 20, pub, 64),
            _disjoint(out, 20, sp - bv64(256), 512),
            _disjoint(pub, 64, sp - bv64(256), 512),
        ]
    )


def _p2a_post(e, x):
    out, pub = e.regs[0], e.regs[1]
    h = UF_KECCAK(pub, bv64(64))
    w1 = h + bv64(1)
    w2 = h + bv64(2)
    w3 = h + bv64(3)
    return z3.And(
        load_le(x.mem, out, 4) == z3.Extract(63, 32, w1),
        load_le(x.mem, out + bv64(4), 4) == z3.Extract(31, 0, w2),
        load_le(x.mem, out + bv64(8), 4) == z3.Extract(63, 32, w2),
        load_le(x.mem, out + bv64(12), 4) == z3.Extract(31, 0, w3),
        load_le(x.mem, out + bv64(16), 4) == z3.Extract(63, 32, w3),
    )


register_spec(
    ProofSpec(
        name="mako_sig_pubkey_to_addr",
        setup=_p2a_setup,
        call_handler=_u256_sig_call,
        postcond=_p2a_post,
    )
)
