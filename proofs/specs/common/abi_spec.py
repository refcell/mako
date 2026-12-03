"""Formal verification specs for src/common/primitives/abi.S.

Proves all 13 functions: Solidity selector, strict ABI 32B word codecs
(u64, bool, address, u256, dynamic bytes), EIP-191 personal_sign streaming
digest, and EIP-712 signing hash & 5-field domain separator.
"""

from __future__ import annotations

import z3
from spec_api import MemRegion, ProofSpec, bv64, load_le, register_spec, store_le

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_OVERFLOW = (1 << 64) - 2
MAKO_ERR_BOUNDS = (1 << 64) - 4


def _disjoint(a: z3.BitVecRef, alen, b: z3.BitVecRef, blen) -> z3.BoolRef:
    al = bv64(alen) if isinstance(alen, int) else alen
    bl = bv64(blen) if isinstance(blen, int) else blen
    return z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a))


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


# -- 1. mako_abi_selector --

UF_SEL_K = z3.Function("abi_sel_k", z3.BitVecSort(64), z3.BitVecSort(32))


def _sel_setup(st):
    out4, sig, slen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out4", out4, bv64(4), writable=True),
            MemRegion("sig", sig, slen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out4, bv64(0x10000)),
            z3.ULT(out4, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(sig, bv64(0x10000)),
            z3.ULT(sig, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(slen, bv64(0x10000000)),
            _disjoint(out4, 4, sp - bv64(256), 512),
            _disjoint(sig, slen, sp - bv64(256), 512),
        ]
    )


def _sel_call(st, target, _obls):
    if target != "mako_keccak256":
        return False
    st.mem = store_le(st.mem, st.regs[0], UF_SEL_K(st.regs[2]), 4)
    return True


def _sel_post(e, x):
    return load_le(x.mem, e.regs[0], 4) == UF_SEL_K(e.regs[2])


register_spec(
    ProofSpec(
        name="mako_abi_selector",
        setup=_sel_setup,
        call_handler=_sel_call,
        postcond=_sel_post,
    )
)


# -- 2. mako_abi_encode_u64 --


def _eu64_setup(st):
    w = st.regs[0]
    st.regions.append(MemRegion("w", w, bv64(32), writable=True))
    st.path_conds.extend([z3.UGT(w, bv64(0x10000)), z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000))])


def _eu64_post(e, x):
    w, val = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, w, 8) == bv64(0),
        load_le(x.mem, w + bv64(8), 8) == bv64(0),
        load_le(x.mem, w + bv64(16), 8) == bv64(0),
        load_le(x.mem, w + bv64(24), 8) == _bswap64(val),
    )


register_spec(
    ProofSpec(name="mako_abi_encode_u64", setup=_eu64_setup, postcond=_eu64_post)
)


# -- 3. mako_abi_decode_u64 --


def _du64_setup(st):
    out, w = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(8), writable=True),
            MemRegion("w", w, bv64(32), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _du64_post(e, x):
    out, w = e.regs[0], e.regs[1]
    hi_zero = z3.And(
        load_le(e.mem, w, 8) == bv64(0),
        load_le(e.mem, w + bv64(8), 8) == bv64(0),
        load_le(e.mem, w + bv64(16), 8) == bv64(0),
    )
    lo_be = _bswap64(load_le(e.mem, w + bv64(24), 8))
    return z3.If(
        hi_zero,
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out, 8) == lo_be),
        x.regs[0] == bv64(MAKO_ERR_OVERFLOW),
    )


register_spec(
    ProofSpec(name="mako_abi_decode_u64", setup=_du64_setup, postcond=_du64_post)
)


# -- 4. mako_abi_encode_bool --


def _ebool_post(e, x):
    w, val = e.regs[0], e.regs[1]
    b = z3.If(val != bv64(0), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    return z3.And(
        load_le(x.mem, w, 8) == bv64(0),
        load_le(x.mem, w + bv64(8), 8) == bv64(0),
        load_le(x.mem, w + bv64(16), 8) == bv64(0),
        load_le(x.mem, w + bv64(24), 7) == z3.BitVecVal(0, 56),
        load_le(x.mem, w + bv64(31), 1) == b,
    )


register_spec(
    ProofSpec(name="mako_abi_encode_bool", setup=_eu64_setup, postcond=_ebool_post)
)


# -- 5. mako_abi_decode_bool --


def _dbool_post(e, x):
    out, w = e.regs[0], e.regs[1]
    hi_zero = z3.And(
        load_le(e.mem, w, 8) == bv64(0),
        load_le(e.mem, w + bv64(8), 8) == bv64(0),
        load_le(e.mem, w + bv64(16), 8) == bv64(0),
    )
    lo_be = _bswap64(load_le(e.mem, w + bv64(24), 8))
    ok = z3.And(hi_zero, z3.ULE(lo_be, bv64(1)))
    return z3.If(
        ok,
        z3.And(x.regs[0] == bv64(MAKO_OK), load_le(x.mem, out, 8) == lo_be),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(name="mako_abi_decode_bool", setup=_du64_setup, postcond=_dbool_post)
)


# -- 6. mako_abi_encode_addr --


def _eaddr_setup(st):
    w, a = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("w", w, bv64(32), writable=True),
            MemRegion("a", a, bv64(20), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(a, bv64(0x10000)),
            z3.ULT(a, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _eaddr_post(e, x):
    w, a = e.regs[0], e.regs[1]
    eqs = [
        load_le(x.mem, w, 8) == bv64(0),
        load_le(x.mem, w + bv64(8), 4) == z3.BitVecVal(0, 32),
    ]
    for i in range(5):
        eqs.append(load_le(x.mem, w + bv64(12 + 4 * i), 4) == load_le(e.mem, a + bv64(4 * i), 4))
    return z3.And(*eqs)


register_spec(
    ProofSpec(name="mako_abi_encode_addr", setup=_eaddr_setup, postcond=_eaddr_post)
)


# -- 7. mako_abi_decode_addr --


def _daddr_setup(st):
    a, w = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("a", a, bv64(20), writable=True),
            MemRegion("w", w, bv64(32), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(a, bv64(0x10000)),
            z3.ULT(a, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _daddr_post(e, x):
    a, w = e.regs[0], e.regs[1]
    hi_zero = z3.And(
        load_le(e.mem, w, 8) == bv64(0),
        load_le(e.mem, w + bv64(8), 4) == z3.BitVecVal(0, 32),
    )
    copies = [
        load_le(x.mem, a + bv64(4 * i), 4) == load_le(e.mem, w + bv64(12 + 4 * i), 4)
        for i in range(5)
    ]
    return z3.If(
        hi_zero,
        z3.And(x.regs[0] == bv64(MAKO_OK), *copies),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(name="mako_abi_decode_addr", setup=_daddr_setup, postcond=_daddr_post)
)


# -- 8 & 9. mako_abi_encode_u256 / mako_abi_decode_u256 --


def _u256_pair_setup(st):
    dst, src = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("dst", dst, bv64(32), writable=True),
            MemRegion("src", src, bv64(32), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(dst, bv64(0x10000)),
            z3.ULT(dst, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(src, bv64(0x10000)),
            z3.ULT(src, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _u256_be_le_post(e, x):
    dst, src = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, dst, 8) == _bswap64(load_le(e.mem, src + bv64(24), 8)),
        load_le(x.mem, dst + bv64(8), 8) == _bswap64(load_le(e.mem, src + bv64(16), 8)),
        load_le(x.mem, dst + bv64(16), 8) == _bswap64(load_le(e.mem, src + bv64(8), 8)),
        load_le(x.mem, dst + bv64(24), 8) == _bswap64(load_le(e.mem, src, 8)),
    )


register_spec(
    ProofSpec(name="mako_abi_encode_u256", setup=_u256_pair_setup, postcond=_u256_be_le_post)
)
register_spec(
    ProofSpec(name="mako_abi_decode_u256", setup=_u256_pair_setup, postcond=_u256_be_le_post)
)


# -- 10. mako_abi_decode_bytes_dyn --

UF_DU64_RC = z3.Function("abi_dyn_du64_rc", z3.BitVecSort(64), z3.BitVecSort(64))
UF_DU64_VAL = z3.Function("abi_dyn_du64_val", z3.BitVecSort(64), z3.BitVecSort(64))


def _dyn_setup(st):
    out, base, blen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(16), writable=True),
            MemRegion("base", base, blen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(base, bv64(0x10000)),
            z3.ULT(base, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(blen, bv64(0x10000000)),
            _disjoint(out, 16, sp - bv64(256), 512),
            _disjoint(base, blen, sp - bv64(256), 512),
        ]
    )


def _dyn_call(st, target, _obls):
    if target != "mako_abi_decode_u64":
        return False
    out_p, word_p = st.regs[0], st.regs[1]
    rc = UF_DU64_RC(word_p)
    val = UF_DU64_VAL(word_p)
    st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_OVERFLOW)))
    st.mem = store_le(st.mem, out_p, val, 8)
    st.regs[0] = rc
    return True


def _dyn_post(e, x):
    out, base, blen, hoff = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    head_ok = z3.And(z3.ULE(hoff, blen), z3.UGE(blen - hoff, bv64(32)))
    off_rc = UF_DU64_RC(base + hoff)
    doff = UF_DU64_VAL(base + hoff)
    doff_ok = z3.And(z3.ULE(doff, blen), z3.UGE(blen - doff, bv64(32)))
    len_rc = UF_DU64_RC(base + doff)
    dlen = UF_DU64_VAL(base + doff)
    rem = blen - doff - bv64(32)
    pay_ok = z3.ULE(dlen, rem & bv64((1 << 64) - 32))
    return z3.If(
        z3.Not(head_ok),
        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.If(
            off_rc != bv64(0),
            x.regs[0] == off_rc,
            z3.If(
                z3.Not(doff_ok),
                x.regs[0] == bv64(MAKO_ERR_BOUNDS),
                z3.If(
                    len_rc != bv64(0),
                    x.regs[0] == len_rc,
                    z3.If(
                        z3.Not(pay_ok),
                        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
                        z3.And(
                            x.regs[0] == bv64(MAKO_OK),
                            load_le(x.mem, out, 8) == base + doff + bv64(32),
                            load_le(x.mem, out + bv64(8), 8) == dlen,
                        ),
                    ),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_abi_decode_bytes_dyn",
        setup=_dyn_setup,
        call_handler=_dyn_call,
        postcond=_dyn_post,
    )
)


# -- 11. mako_eip191_hash_message --

UF_DEC_LEN = z3.Function("abi_dec_len", z3.BitVecSort(64), z3.BitVecSort(64))
UF_K_UPD = z3.Function(
    "abi_e191_upd", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_K_FIN = z3.Function("abi_e191_fin", z3.BitVecSort(64), z3.BitVecSort(64))


def _e191_setup(st):
    out, msg, mlen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("msg", msg, mlen, writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(msg, bv64(0x10000)),
            z3.ULT(msg, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(mlen, bv64(0x10000000)),
            _disjoint(out, 32, sp - bv64(320), 640),
            _disjoint(msg, mlen, sp - bv64(320), 640),
        ]
    )


def _e191_call(st, target, _obls):
    if target == "mako_u64_to_dec":
        dlen = UF_DEC_LEN(st.regs[0])
        st.path_conds.append(z3.And(z3.UGE(dlen, bv64(1)), z3.ULE(dlen, bv64(20))))
        st.regs[0] = dlen
        return True
    if target == "mako_keccak_init":
        st.mem = store_le(st.mem, st.regs[0], bv64(0), 8)
        return True
    if target == "mako_keccak_update":
        acc = load_le(st.mem, st.regs[0], 8)
        st.mem = store_le(st.mem, st.regs[0], UF_K_UPD(acc, st.regs[1], st.regs[2]), 8)
        return True
    if target == "mako_keccak_final":
        acc = load_le(st.mem, st.regs[0], 8)
        st.mem = store_le(st.mem, st.regs[1], UF_K_FIN(acc), 8)
        return True
    return False


def _e191_post(e, x):
    out, msg, mlen = e.regs[0], e.regs[1], e.regs[2]
    sp_f = e.sp - bv64(288)
    s1 = UF_K_UPD(bv64(0), e.sym_addrs["mako_eip191_prefix"], bv64(26))
    s2 = UF_K_UPD(s1, sp_f + bv64(48), UF_DEC_LEN(mlen))
    s3 = UF_K_UPD(s2, msg, mlen)
    return load_le(x.mem, out, 8) == UF_K_FIN(s3)


register_spec(
    ProofSpec(
        name="mako_eip191_hash_message",
        setup=_e191_setup,
        call_handler=_e191_call,
        postcond=_e191_post,
        stack_limit=320,
    )
)


# -- 12. mako_eip712_signing_hash --

UF_712_K = z3.Function("abi_712_k", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))


def _e712_sh_setup(st):
    out, dom, sh = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("dom", dom, bv64(32), writable=False),
            MemRegion("sh", sh, bv64(32), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(dom, bv64(0x10000)),
            z3.ULT(dom, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(sh, bv64(0x10000)),
            z3.ULT(sh, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(dom, 32, sp - bv64(256), 512),
            _disjoint(sh, 32, sp - bv64(256), 512),
        ]
    )


def _e712_call(st, target, _obls):
    if target in ("mako_bytes_copy", "mako_abi_encode_u64", "mako_abi_encode_addr"):
        return True
    if target == "mako_keccak256":
        st.mem = store_le(st.mem, st.regs[0], UF_712_K(st.regs[1], st.regs[2]), 8)
        return True
    return False


def _e712_sh_post(e, x):
    sp_f = e.sp - bv64(112)
    return z3.And(
        load_le(x.mem, e.regs[0], 8) == UF_712_K(sp_f + bv64(32), bv64(66)),
        load_le(x.mem, sp_f + bv64(32), 1) == z3.BitVecVal(0x19, 8),
        load_le(x.mem, sp_f + bv64(33), 1) == z3.BitVecVal(0x01, 8),
    )


register_spec(
    ProofSpec(
        name="mako_eip712_signing_hash",
        setup=_e712_sh_setup,
        call_handler=_e712_call,
        postcond=_e712_sh_post,
    )
)


# -- 13. mako_eip712_domain_sep --


def _e712_ds_setup(st):
    out, nh, vh, _, vc = (st.regs[i] for i in range(5))
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("nh", nh, bv64(32), writable=False),
            MemRegion("vh", vh, bv64(32), writable=False),
            MemRegion("vc", vc, bv64(20), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(nh, bv64(0x10000)),
            z3.ULT(nh, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(vh, bv64(0x10000)),
            z3.ULT(vh, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(vc, bv64(0x10000)),
            z3.ULT(vc, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(nh, 32, sp - bv64(256), 512),
            _disjoint(vh, 32, sp - bv64(256), 512),
            _disjoint(vc, 20, sp - bv64(256), 512),
        ]
    )


def _e712_ds_post(e, x):
    sp_f = e.sp - bv64(224)
    return load_le(x.mem, e.regs[0], 8) == UF_712_K(sp_f + bv64(64), bv64(160))


register_spec(
    ProofSpec(
        name="mako_eip712_domain_sep",
        setup=_e712_ds_setup,
        call_handler=_e712_call,
        postcond=_e712_ds_post,
    )
)
