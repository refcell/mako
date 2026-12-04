"""100% formal machine-code proofs for src/utilities/net/noise.S (Noise_XX_25519)."""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_OVERFLOW = -2 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_BOUNDS = -4 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_NOT_FOUND = -13 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_CRYPTO = -15 & 0xFFFFFFFFFFFFFFFF

_KEY_LEN = 32
_HASH_LEN = 32
_TAG_LEN = 16
_NONCE_LEN = 12
_HDR_LEN = 2
_MAX_MSG = 65535
_MAX_PT = 65519
_MAX_FRAME = 65537

_CS_KEY = 0
_CS_NONCE = 32
_CS_HAS_KEY = 40
_CS_SIZE = 48

_SS_CS = 0
_SS_CK = 48
_SS_H = 80
_SS_SIZE = 112

_SHA256_CTX_SIZE = 112

_PROTO_W0 = 0x58585F6573696F4E  # "Noise_XX"
_PROTO_W1 = 0x435F39313535325F  # "_25519_C"
_PROTO_W2 = 0x6C6F506168436168  # "haChaPol"
_PROTO_W3 = 0x3635324148535F79  # "y_SHA256"

_B0 = 0x20000000
_B1 = 0x20020000
_B2 = 0x20040000
_B3 = 0x20060000


def _check_slice(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    write: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    ok_list: List[z3.BoolRef] = []
    for reg in st.regions:
        if write and not reg.writable:
            continue
        ok_list.append(
            z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            )
        )
    ok_list.append(
        z3.And(
            z3.UGE(ptr, st.stack_top - bv64(st.stack_limit)),
            z3.ULE(length, bv64(st.stack_limit)),
            z3.ULE(
                ptr - (st.stack_top - bv64(st.stack_limit)),
                bv64(st.stack_limit) - length,
            ),
        )
    )
    obs.append((f"{tag}_slice", z3.Implies(pcond, z3.Or(length == bv64(0), *ok_list))))


def _noise_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_noise_copy_bytes":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        obs.append((f"{tag}_len", z3.Implies(pcond, z3.ULE(st.regs[2], bv64(_MAX_FRAME)))))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sha256_zero_bytes":
        _check_slice(st, st.regs[0], st.regs[1], True, obs, f"{tag}_dst")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_noise_cs_init":
        _check_slice(st, st.regs[0], bv64(_CS_SIZE), True, obs, f"{tag}_cs")
        _check_slice(st, st.regs[1], bv64(_KEY_LEN), False, obs, f"{tag}_key")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_noise_cs_wipe":
        _check_slice(st, st.regs[0], bv64(_CS_SIZE), True, obs, f"{tag}_cs")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_chacha20_poly1305_seal":
        _check_slice(st, st.regs[0], st.regs[7], True, obs, f"{tag}_ct")
        _check_slice(st, st.regs[1], bv64(_TAG_LEN), True, obs, f"{tag}_tag")
        _check_slice(st, st.regs[2], bv64(_KEY_LEN), False, obs, f"{tag}_key")
        _check_slice(st, st.regs[3], bv64(_NONCE_LEN), False, obs, f"{tag}_nc")
        _check_slice(st, st.regs[4], st.regs[5], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[6], st.regs[7], False, obs, f"{tag}_pt")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_chacha20_poly1305_open":
        _check_slice(st, st.regs[0], st.regs[6], True, obs, f"{tag}_pt")
        _check_slice(st, st.regs[1], bv64(_KEY_LEN), False, obs, f"{tag}_key")
        _check_slice(st, st.regs[2], bv64(_NONCE_LEN), False, obs, f"{tag}_nc")
        _check_slice(st, st.regs[3], st.regs[4], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[5], st.regs[6], False, obs, f"{tag}_ct")
        _check_slice(st, st.regs[7], bv64(_TAG_LEN), False, obs, f"{tag}_tag")
        ok = z3.Bool(f"cc_ok_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_CRYPTO))
        return
    if target == "mako_sha256_init":
        _check_slice(st, st.regs[0], bv64(_SHA256_CTX_SIZE), True, obs, f"{tag}_ctx")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sha256_update":
        _check_slice(st, st.regs[0], bv64(_SHA256_CTX_SIZE), True, obs, f"{tag}_ctx")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_data")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sha256_final":
        _check_slice(st, st.regs[0], bv64(_SHA256_CTX_SIZE), True, obs, f"{tag}_ctx")
        _check_slice(st, st.regs[1], bv64(_HASH_LEN), True, obs, f"{tag}_out")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_hkdf_sha256":
        _check_slice(st, st.regs[0], st.regs[1], True, obs, f"{tag}_okm")
        _check_slice(st, st.regs[2], st.regs[3], False, obs, f"{tag}_salt")
        _check_slice(st, st.regs[4], st.regs[5], False, obs, f"{tag}_ikm")
        _check_slice(st, st.regs[6], st.regs[7], False, obs, f"{tag}_info")
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_MAKO_OK)
        return
    if target == "mako_noise_cs_encrypt_ad":
        _check_slice(st, st.regs[0], bv64(_CS_SIZE), True, obs, f"{tag}_cs")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[3], st.regs[4], False, obs, f"{tag}_pt")
        _check_slice(st, st.regs[5], st.regs[6], True, obs, f"{tag}_out")
        plen, cap = st.regs[4], st.regs[6]
        rv = z3.BitVec(f"enc_rv_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    z3.ULE(rv, cap),
                    z3.ULE(rv, bv64(_MAX_MSG)),
                    z3.Or(rv == plen, rv == plen + bv64(_TAG_LEN)),
                ),
                rv == bv64(_MAKO_ERR_INVALID),
                rv == bv64(_MAKO_ERR_OVERFLOW),
                rv == bv64(_MAKO_ERR_BOUNDS),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_noise_cs_decrypt_ad":
        _check_slice(st, st.regs[0], bv64(_CS_SIZE), True, obs, f"{tag}_cs")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[3], st.regs[4], False, obs, f"{tag}_ct")
        _check_slice(st, st.regs[5], st.regs[6], True, obs, f"{tag}_out")
        clen, cap = st.regs[4], st.regs[6]
        rv = z3.BitVec(f"dec_rv_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.ULE(rv, cap), z3.ULE(rv, clen), z3.ULE(rv, bv64(_MAX_MSG))),
                rv == bv64(_MAKO_ERR_INVALID),
                rv == bv64(_MAKO_ERR_OVERFLOW),
                rv == bv64(_MAKO_ERR_BOUNDS),
                rv == bv64(_MAKO_ERR_CRYPTO),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_noise_sym_mix_hash":
        _check_slice(st, st.regs[0], bv64(_SS_SIZE), True, obs, f"{tag}_ss")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_data")
        obs.append((f"{tag}_len", z3.Implies(pcond, z3.ULE(st.regs[2], bv64(_MAX_MSG)))))
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_MAKO_OK)
        return
    raise AssertionError(f"unexpected callee in noise_spec: {target}")


# 1. mako_noise_copy_bytes(dst, src, len)
register_spec(
    ProofSpec(
        name="mako_noise_copy_bytes",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("dst", bv64(_B0), bv64(_MAX_FRAME), True),
                MemRegion("src", bv64(_B1), bv64(_MAX_FRAME), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
        ),
        loops=[
            LoopInvariant(
                label=".Lncp_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[2], bv64(_MAX_FRAME)),
                    z3.ULE(st.regs[3], st.regs[2]),
                ),
                variant=lambda e, st: st.regs[2] - st.regs[3],
                havoc_regs=[3, 4],
                havoc_mem=True,
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
    )
)


# 2. mako_noise_make_nonce(out12, n)
register_spec(
    ProofSpec(
        name="mako_noise_make_nonce",
        setup=lambda st: st.regions.append(MemRegion("out", bv64(_B0), bv64(_NONCE_LEN), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0], 4) == z3.BitVecVal(0, 32),
            load_le(r.mem, e.regs[0] + bv64(4), 8) == e.regs[1],
        ),
    )
)


# 3. mako_noise_cs_init(cs, key32_or_null)
register_spec(
    ProofSpec(
        name="mako_noise_cs_init",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True),
                MemRegion("key", bv64(_B1), bv64(_KEY_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_B1)),
        ),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0] + bv64(_CS_NONCE), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_CS_HAS_KEY), 8)
            == z3.If(e.regs[1] == bv64(0), bv64(0), bv64(1)),
            z3.If(
                e.regs[1] == bv64(0),
                z3.And(
                    *[
                        load_le(r.mem, e.regs[0] + bv64(off), 8) == bv64(0)
                        for off in (0, 8, 16, 24)
                    ]
                ),
                z3.And(
                    *[
                        load_le(r.mem, e.regs[0] + bv64(off), 8)
                        == load_le(e.mem, e.regs[1] + bv64(off), 8)
                        for off in (0, 8, 16, 24)
                    ]
                ),
            ),
        ),
    )
)


# 4. mako_noise_cs_wipe(cs)
register_spec(
    ProofSpec(
        name="mako_noise_cs_wipe",
        setup=lambda st: st.regions.append(MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.And(
            *[load_le(r.mem, e.regs[0] + bv64(off), 8) == bv64(0) for off in (0, 8, 16, 24, 32, 40)]
        ),
    )
)


# 5. mako_noise_cs_rekey(cs)
register_spec(
    ProofSpec(
        name="mako_noise_cs_rekey",
        setup=lambda st: st.regions.append(MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.If(
            load_le(e.mem, e.regs[0] + bv64(_CS_HAS_KEY), 8) == bv64(0),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_OK),
        ),
    )
)


# 6. mako_noise_cs_encrypt_ad(cs, aad, alen, pt, plen, out, out_cap)
def _post_enc_ad(e, r):
    cs, alen, plen, cap = e.regs[0], e.regs[2], e.regs[4], e.regs[6]
    hk = load_le(e.mem, cs + bv64(_CS_HAS_KEY), 8)
    nc = load_le(e.mem, cs + bv64(_CS_NONCE), 8)
    plain_post = z3.If(
        z3.UGT(plen, bv64(_MAX_MSG)),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(z3.UGT(plen, cap), r.regs[0] == bv64(_MAKO_ERR_BOUNDS), r.regs[0] == plen),
    )
    ct_len = plen + bv64(_TAG_LEN)
    keyed_post = z3.If(
        z3.UGT(plen, bv64(_MAX_PT)),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            nc == bv64(0xFFFFFFFFFFFFFFFF),
            r.regs[0] == bv64(_MAKO_ERR_OVERFLOW),
            z3.If(
                z3.UGT(ct_len, cap),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                z3.And(
                    r.regs[0] == ct_len,
                    load_le(r.mem, cs + bv64(_CS_NONCE), 8) == nc + bv64(1),
                ),
            ),
        ),
    )
    return z3.If(
        z3.UGT(alen, bv64(_MAX_MSG)),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(hk == bv64(0), plain_post, keyed_post),
    )


register_spec(
    ProofSpec(
        name="mako_noise_cs_encrypt_ad",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True),
                MemRegion("aad", bv64(_B1), st.regs[2], False),
                MemRegion("pt", bv64(_B2), st.regs[4], False),
                MemRegion("out", bv64(_B3), st.regs[6], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[4], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[6], bv64(_MAX_FRAME)),
        ),
        call_handler=_noise_call_handler,
        postcond=_post_enc_ad,
    )
)


# 7. mako_noise_cs_decrypt_ad(cs, aad, alen, ct, clen, out, out_cap)
def _post_dec_ad(e, r):
    cs, alen, clen, cap = e.regs[0], e.regs[2], e.regs[4], e.regs[6]
    hk = load_le(e.mem, cs + bv64(_CS_HAS_KEY), 8)
    nc = load_le(e.mem, cs + bv64(_CS_NONCE), 8)
    plen = clen - bv64(_TAG_LEN)
    plain_post = z3.If(
        z3.UGT(clen, cap),
        r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
        r.regs[0] == clen,
    )
    keyed_post = z3.If(
        nc == bv64(0xFFFFFFFFFFFFFFFF),
        r.regs[0] == bv64(_MAKO_ERR_OVERFLOW),
        z3.If(
            z3.ULT(clen, bv64(_TAG_LEN)),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.If(
                z3.UGT(plen, cap),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                z3.Or(
                    z3.And(
                        r.regs[0] == plen,
                        load_le(r.mem, cs + bv64(_CS_NONCE), 8) == nc + bv64(1),
                    ),
                    z3.And(
                        r.regs[0] == bv64(_MAKO_ERR_CRYPTO),
                        load_le(r.mem, cs + bv64(_CS_NONCE), 8) == nc,
                    ),
                ),
            ),
        ),
    )
    return z3.If(
        z3.Or(z3.UGT(alen, bv64(_MAX_MSG)), z3.UGT(clen, bv64(_MAX_MSG))),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(hk == bv64(0), plain_post, keyed_post),
    )


register_spec(
    ProofSpec(
        name="mako_noise_cs_decrypt_ad",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True),
                MemRegion("aad", bv64(_B1), st.regs[2], False),
                MemRegion("ct", bv64(_B2), st.regs[4], False),
                MemRegion("out", bv64(_B3), st.regs[6], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[4], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[6], bv64(_MAX_FRAME)),
        ),
        call_handler=_noise_call_handler,
        postcond=_post_dec_ad,
    )
)


# 8. mako_noise_sym_init_xx(ss)
register_spec(
    ProofSpec(
        name="mako_noise_sym_init_xx",
        setup=lambda st: st.regions.append(MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0] + bv64(_CS_NONCE), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_CS_HAS_KEY), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_SS_CK + 0), 8) == bv64(_PROTO_W0),
            load_le(r.mem, e.regs[0] + bv64(_SS_CK + 8), 8) == bv64(_PROTO_W1),
            load_le(r.mem, e.regs[0] + bv64(_SS_CK + 16), 8) == bv64(_PROTO_W2),
            load_le(r.mem, e.regs[0] + bv64(_SS_CK + 24), 8) == bv64(_PROTO_W3),
            load_le(r.mem, e.regs[0] + bv64(_SS_H + 0), 8) == bv64(_PROTO_W0),
            load_le(r.mem, e.regs[0] + bv64(_SS_H + 8), 8) == bv64(_PROTO_W1),
            load_le(r.mem, e.regs[0] + bv64(_SS_H + 16), 8) == bv64(_PROTO_W2),
            load_le(r.mem, e.regs[0] + bv64(_SS_H + 24), 8) == bv64(_PROTO_W3),
        ),
    )
)


# 9. mako_noise_sym_mix_hash(ss, data, len)
register_spec(
    ProofSpec(
        name="mako_noise_sym_mix_hash",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True),
                MemRegion("data", bv64(_B1), st.regs[2], False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
        ),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.If(
            z3.UGT(e.regs[2], bv64(_MAX_MSG)),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_OK),
        ),
    )
)


# 10. mako_noise_sym_mix_key(ss, ikm32)
register_spec(
    ProofSpec(
        name="mako_noise_sym_mix_key",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True),
                MemRegion("ikm", bv64(_B1), bv64(_KEY_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.BoolVal(True),
    )
)


# 11. mako_noise_sym_encrypt_and_hash(ss, pt, plen, out, out_cap)
register_spec(
    ProofSpec(
        name="mako_noise_sym_encrypt_and_hash",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True),
                MemRegion("pt", bv64(_B1), st.regs[2], False),
                MemRegion("out", bv64(_B2), st.regs[4], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
            z3.ULE(st.regs[4], bv64(_MAX_MSG)),
        ),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.ULE(r.regs[0], e.regs[4]), z3.ULE(r.regs[0], bv64(_MAX_MSG))),
            r.regs[0] < bv64(0),
        ),
    )
)


# 12. mako_noise_sym_decrypt_and_hash(ss, ct, clen, out, out_cap)
register_spec(
    ProofSpec(
        name="mako_noise_sym_decrypt_and_hash",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True),
                MemRegion("ct", bv64(_B1), st.regs[2], False),
                MemRegion("out", bv64(_B2), st.regs[4], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
            z3.ULE(st.regs[4], bv64(_MAX_MSG)),
        ),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.Or(
            z3.And(z3.ULE(r.regs[0], e.regs[4]), z3.ULE(r.regs[0], e.regs[2])),
            r.regs[0] < bv64(0),
        ),
    )
)


# 13. mako_noise_sym_split(ss, c1, c2)
register_spec(
    ProofSpec(
        name="mako_noise_sym_split",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("ss", bv64(_B0), bv64(_SS_SIZE), True),
                MemRegion("c1", bv64(_B1), bv64(_CS_SIZE), True),
                MemRegion("c2", bv64(_B2), bv64(_CS_SIZE), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
        ),
        call_handler=_noise_call_handler,
        postcond=lambda e, r: z3.BoolVal(True),
    )
)


# 14. mako_noise_frame_seal(cs, pt, plen, frame_out, frame_cap)
def _post_frame_seal(e, r):
    hk = load_le(e.mem, e.regs[0] + bv64(_CS_HAS_KEY), 8)
    plen, fcap = e.regs[2], e.regs[4]
    need = plen + bv64(_HDR_LEN + _TAG_LEN)
    return z3.If(
        z3.Or(hk == bv64(0), z3.UGT(plen, bv64(_MAX_PT))),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            z3.UGT(need, fcap),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(
                z3.And(
                    z3.UGE(r.regs[0], bv64(_HDR_LEN)),
                    z3.ULE(r.regs[0], fcap),
                    z3.ULE(r.regs[0], bv64(_MAX_FRAME)),
                ),
                r.regs[0] < bv64(0),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_noise_frame_seal",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True),
                MemRegion("pt", bv64(_B1), st.regs[2], False),
                MemRegion("out", bv64(_B2), st.regs[4], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[4], bv64(_MAX_FRAME)),
        ),
        call_handler=_noise_call_handler,
        postcond=_post_frame_seal,
    )
)


# 15. mako_noise_frame_open(cs, frame, frame_len, pt_out, pt_cap)
def _post_frame_open(e, r):
    hk = load_le(e.mem, e.regs[0] + bv64(_CS_HAS_KEY), 8)
    frame, flen, cap = e.regs[1], e.regs[2], e.regs[4]
    hi = z3.ZeroExt(56, load_le(e.mem, frame, 1))
    lo = z3.ZeroExt(56, load_le(e.mem, frame + bv64(1), 1))
    blen = (hi << bv64(8)) | lo
    return z3.If(
        z3.Or(hk == bv64(0), z3.UGT(flen, bv64(_MAX_FRAME))),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            z3.ULT(flen, bv64(_HDR_LEN)),
            r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.If(
                z3.ULT(blen, bv64(_TAG_LEN)),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
                z3.If(
                    z3.UGT(blen + bv64(_HDR_LEN), flen),
                    r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                    z3.Or(
                        z3.And(z3.ULE(r.regs[0], cap), z3.ULE(r.regs[0], blen)),
                        r.regs[0] < bv64(0),
                    ),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_noise_frame_open",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("cs", bv64(_B0), bv64(_CS_SIZE), True),
                MemRegion("fr", bv64(_B1), st.regs[2], False),
                MemRegion("pt", bv64(_B2), st.regs[4], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_FRAME)),
            z3.ULE(st.regs[4], bv64(_MAX_MSG)),
        ),
        call_handler=_noise_call_handler,
        postcond=_post_frame_open,
    )
)
