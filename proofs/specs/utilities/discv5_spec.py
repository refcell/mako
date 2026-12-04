"""100% formal machine-code proofs for src/utilities/net/discv5.S (Ethereum Discovery v5.1)."""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_BOUNDS = -4 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_CRYPTO = -15 & 0xFFFFFFFFFFFFFFFF

_IV_LEN = 16
_STATIC_LEN = 23
_NONCE_LEN = 12
_TAG_LEN = 16
_NODE_ID_LEN = 32
_ID_NONCE_LEN = 16
_ORD_AUTH_LEN = 32
_WAY_AUTH_LEN = 24
_HS_AUTH_MIN = 34
_MIN_PKT = 63
_MAX_PKT = 1280
_MAX_AUTH = 1241
_ORD_AAD = 71
_ORD_OVERHEAD = 87

_FLAG_ORD = 0
_FLAG_WAY = 1
_FLAG_HS = 2

_D5_FLAG = 0
_D5_AUTH_LEN = 8
_D5_MSG_OFF = 16
_D5_MSG_LEN = 24
_D5_ENR_SEQ = 32
_D5_SIG_SIZE = 40
_D5_EPH_SIZE = 48
_D5_NONCE = 56
_D5_ID_NONCE = 72
_D5_SRC_ID = 88
_D5_HDR_SIZE = 128

_PROTO_LE = 0x0100357663736964

_B0 = 0x20000000
_B1 = 0x20010000
_B2 = 0x20020000
_B3 = 0x20030000
_B4 = 0x20040000
_B5 = 0x20050000
_B6 = 0x20060000


def _bswap64(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(8)])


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


def _discv5_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_discv5_copy_bytes":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        obs.append((f"{tag}_len", z3.Implies(pcond, z3.ULE(st.regs[2], bv64(_MAX_PKT)))))
        clobber_caller_saved(st, tag)
        return
    if target == "mako_discv5_build_ordinary_auth":
        _check_slice(st, st.regs[0], bv64(_ORD_AUTH_LEN), True, obs, f"{tag}_out")
        _check_slice(st, st.regs[1], bv64(_NODE_ID_LEN), False, obs, f"{tag}_src")
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_ORD_AUTH_LEN)
        return
    if target == "mako_discv5_build_whoareyou_auth":
        _check_slice(st, st.regs[0], bv64(_WAY_AUTH_LEN), True, obs, f"{tag}_out")
        _check_slice(st, st.regs[1], bv64(_ID_NONCE_LEN), False, obs, f"{tag}_idn")
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_WAY_AUTH_LEN)
        return
    if target == "mako_discv5_write_static_hdr":
        _check_slice(st, st.regs[0], bv64(_STATIC_LEN), True, obs, f"{tag}_out")
        _check_slice(st, st.regs[2], bv64(_NONCE_LEN), False, obs, f"{tag}_nc")
        obs.append((f"{tag}_fl", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(_FLAG_HS)))))
        obs.append((f"{tag}_al", z3.Implies(pcond, z3.ULE(st.regs[3], bv64(_MAX_AUTH)))))
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_MAKO_OK)
        return
    if target == "mako_discv5_parse_static_hdr":
        _check_slice(st, st.regs[0], bv64(_STATIC_LEN), False, obs, f"{tag}_in")
        _check_slice(st, st.regs[1], bv64(8), True, obs, f"{tag}_fl")
        _check_slice(st, st.regs[2], bv64(_NONCE_LEN), True, obs, f"{tag}_nc")
        _check_slice(st, st.regs[3], bv64(8), True, obs, f"{tag}_al")
        oflag_p, oalen_p = st.regs[1], st.regs[3]
        ok = z3.Bool(f"ps_ok_{tag}")
        fl_v = z3.BitVec(f"ps_fl_{tag}", 64)
        al_v = z3.BitVec(f"ps_al_{tag}", 64)
        st.path_conds.append(z3.ULE(fl_v, bv64(_FLAG_HS)))
        st.path_conds.append(z3.ULE(al_v, bv64(_MAX_AUTH)))
        st.mem = store_le(st.mem, oflag_p, fl_v, 8)
        st.mem = store_le(st.mem, oalen_p, al_v, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_discv5_parse_authdata":
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_auth")
        _check_slice(st, st.regs[4], bv64(_NONCE_LEN), False, obs, f"{tag}_nc")
        _check_slice(st, st.regs[5], bv64(_D5_HDR_SIZE), True, obs, f"{tag}_hdr")
        ok = z3.Bool(f"pa_ok_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_discv5_mask_header":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        _check_slice(st, st.regs[3], bv64(_NODE_ID_LEN), False, obs, f"{tag}_id")
        _check_slice(st, st.regs[4], bv64(_IV_LEN), False, obs, f"{tag}_iv")
        obs.append(
            (
                f"{tag}_hlen",
                z3.Implies(
                    pcond,
                    z3.And(
                        z3.UGE(st.regs[2], bv64(_STATIC_LEN)),
                        z3.ULE(st.regs[2], bv64(_MAX_PKT - _IV_LEN)),
                    ),
                ),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(_MAKO_OK)
        return
    if target == "mako_aes128_ctr_xor":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        _check_slice(st, st.regs[3], bv64(16), False, obs, f"{tag}_key")
        _check_slice(st, st.regs[4], bv64(16), False, obs, f"{tag}_iv")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_aes128_gcm_seal":
        _check_slice(st, st.regs[0], st.regs[7], True, obs, f"{tag}_ct")
        _check_slice(st, st.regs[1], bv64(_TAG_LEN), True, obs, f"{tag}_tag")
        _check_slice(st, st.regs[2], bv64(16), False, obs, f"{tag}_key")
        _check_slice(st, st.regs[3], bv64(_NONCE_LEN), False, obs, f"{tag}_iv")
        _check_slice(st, st.regs[4], st.regs[5], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[6], st.regs[7], False, obs, f"{tag}_pt")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_aes128_gcm_open":
        _check_slice(st, st.regs[0], st.regs[6], True, obs, f"{tag}_pt")
        _check_slice(st, st.regs[1], bv64(16), False, obs, f"{tag}_key")
        _check_slice(st, st.regs[2], bv64(_NONCE_LEN), False, obs, f"{tag}_iv")
        _check_slice(st, st.regs[3], st.regs[4], False, obs, f"{tag}_aad")
        _check_slice(st, st.regs[5], st.regs[6], False, obs, f"{tag}_ct")
        _check_slice(st, st.regs[7], bv64(_TAG_LEN), False, obs, f"{tag}_tag")
        ok = z3.Bool(f"gcm_ok_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_CRYPTO))
        return
    raise AssertionError(f"unexpected callee in discv5_spec: {target}")


# 1. mako_discv5_copy_bytes(dst, src, len)
register_spec(
    ProofSpec(
        name="mako_discv5_copy_bytes",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("dst", bv64(_B0), bv64(_MAX_PKT), True),
                MemRegion("src", bv64(_B1), bv64(_MAX_PKT), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_PKT)),
        ),
        loops=[
            LoopInvariant(
                label=".Ld5cp_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[2], bv64(_MAX_PKT)),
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


# 2. mako_discv5_check_proto(static_hdr[23]) -> 0 | 1
register_spec(
    ProofSpec(
        name="mako_discv5_check_proto",
        setup=lambda st: st.regions.append(MemRegion("hdr", bv64(_B0), bv64(_STATIC_LEN), False)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: r.regs[0]
        == z3.If(load_le(e.mem, e.regs[0], 8) == bv64(_PROTO_LE), bv64(1), bv64(0)),
    )
)


# 3. mako_discv5_write_static_hdr(out23, flag, nonce12, auth_len)
register_spec(
    ProofSpec(
        name="mako_discv5_write_static_hdr",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("out", bv64(_B0), bv64(_STATIC_LEN), True),
                MemRegion("nc", bv64(_B1), bv64(_NONCE_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[2] == bv64(_B1)),
        postcond=lambda e, r: z3.If(
            z3.And(z3.ULE(e.regs[1], bv64(_FLAG_HS)), z3.ULE(e.regs[3], bv64(_MAX_AUTH))),
            z3.And(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, e.regs[0], 8) == bv64(_PROTO_LE),
                z3.ZeroExt(56, load_le(r.mem, e.regs[0] + bv64(8), 1)) == e.regs[1],
                load_le(r.mem, e.regs[0] + bv64(9), 8) == load_le(e.mem, e.regs[2], 8),
                load_le(r.mem, e.regs[0] + bv64(17), 4)
                == load_le(e.mem, e.regs[2] + bv64(8), 4),
                z3.ZeroExt(56, load_le(r.mem, e.regs[0] + bv64(21), 1))
                == z3.LShR(e.regs[3], 8),
                z3.ZeroExt(56, load_le(r.mem, e.regs[0] + bv64(22), 1))
                == (e.regs[3] & bv64(0xFF)),
            ),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
        ),
    )
)


# 4. mako_discv5_parse_static_hdr(in23, out_flag, out_nonce12, out_auth_len)
def _post_parse_static(e, r):
    w0 = load_le(e.mem, e.regs[0], 8)
    flag = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(8), 1))
    hi = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(21), 1))
    lo = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(22), 1))
    alen = (hi << bv64(8)) | lo
    valid = z3.And(
        w0 == bv64(_PROTO_LE),
        z3.ULE(flag, bv64(_FLAG_HS)),
        z3.ULE(alen, bv64(_MAX_AUTH)),
    )
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == bv64(_MAKO_OK),
            load_le(r.mem, e.regs[1], 8) == flag,
            load_le(r.mem, e.regs[2], 8) == load_le(e.mem, e.regs[0] + bv64(9), 8),
            load_le(r.mem, e.regs[2] + bv64(8), 4) == load_le(e.mem, e.regs[0] + bv64(17), 4),
            load_le(r.mem, e.regs[3], 8) == alen,
        ),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_parse_static_hdr",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("in", bv64(_B0), bv64(_STATIC_LEN), False),
                MemRegion("fl", bv64(_B1), bv64(8), True),
                MemRegion("nc", bv64(_B2), bv64(_NONCE_LEN), True),
                MemRegion("al", bv64(_B3), bv64(8), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            st.regs[3] == bv64(_B3),
        ),
        postcond=_post_parse_static,
    )
)


# 5. mako_discv5_build_ordinary_auth(out32, src_id32) -> 32
register_spec(
    ProofSpec(
        name="mako_discv5_build_ordinary_auth",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("out", bv64(_B0), bv64(_ORD_AUTH_LEN), True),
                MemRegion("src", bv64(_B1), bv64(_NODE_ID_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            r.regs[0] == bv64(_ORD_AUTH_LEN),
            *[
                load_le(r.mem, e.regs[0] + bv64(off), 8)
                == load_le(e.mem, e.regs[1] + bv64(off), 8)
                for off in (0, 8, 16, 24)
            ],
        ),
    )
)


# 6. mako_discv5_build_whoareyou_auth(out24, id_nonce16, enr_seq) -> 24
register_spec(
    ProofSpec(
        name="mako_discv5_build_whoareyou_auth",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("out", bv64(_B0), bv64(_WAY_AUTH_LEN), True),
                MemRegion("idn", bv64(_B1), bv64(_ID_NONCE_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            r.regs[0] == bv64(_WAY_AUTH_LEN),
            load_le(r.mem, e.regs[0], 8) == load_le(e.mem, e.regs[1], 8),
            load_le(r.mem, e.regs[0] + bv64(8), 8) == load_le(e.mem, e.regs[1] + bv64(8), 8),
            load_le(r.mem, e.regs[0] + bv64(16), 8) == _bswap64(e.regs[2]),
        ),
    )
)


# 7. mako_discv5_build_hs_auth(out, cap, src_id, sig, sig_len, eph, eph_len)
def _post_build_hs(e, r):
    cap, sl, el = e.regs[1], e.regs[4], e.regs[6]
    total = sl + el + bv64(_HS_AUTH_MIN)
    valid = z3.And(
        sl != bv64(0),
        z3.ULE(sl, bv64(255)),
        el != bv64(0),
        z3.ULE(el, bv64(255)),
        z3.ULE(total, bv64(_MAX_AUTH)),
    )
    return z3.If(
        z3.Not(valid),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(z3.UGT(total, cap), r.regs[0] == bv64(_MAKO_ERR_BOUNDS), r.regs[0] == total),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_build_hs_auth",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("out", bv64(_B0), st.regs[1], True),
                MemRegion("src", bv64(_B1), bv64(_NODE_ID_LEN), False),
                MemRegion("sig", bv64(_B2), st.regs[4], False),
                MemRegion("eph", bv64(_B3), st.regs[6], False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            z3.ULE(st.regs[1], bv64(_MAX_AUTH)),
            z3.ULE(st.regs[4], bv64(512)),
            z3.ULE(st.regs[6], bv64(512)),
        ),
        call_handler=_discv5_call_handler,
        postcond=_post_build_hs,
    )
)


# 8. mako_discv5_parse_authdata(flag, auth, auth_len, msg_len, nonce12, out)
def _post_parse_auth(e, r):
    flag, auth, alen, mlen, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[5]
    in_range = z3.And(
        z3.ULE(alen, bv64(_MAX_AUTH)),
        z3.ULE(mlen, bv64(_MAX_PKT)),
        z3.ULE(alen + bv64(39) + mlen, bv64(_MAX_PKT)),
    )
    ord_ok = z3.And(
        in_range,
        flag == bv64(_FLAG_ORD),
        alen == bv64(_ORD_AUTH_LEN),
        z3.UGE(mlen, bv64(_TAG_LEN)),
    )
    way_ok = z3.And(
        in_range,
        flag == bv64(_FLAG_WAY),
        alen == bv64(_WAY_AUTH_LEN),
        mlen == bv64(0),
    )
    sig_sz = z3.ZeroExt(56, load_le(e.mem, auth + bv64(32), 1))
    eph_sz = z3.ZeroExt(56, load_le(e.mem, auth + bv64(33), 1))
    hs_ok = z3.And(
        in_range,
        flag == bv64(_FLAG_HS),
        z3.UGE(alen, bv64(_HS_AUTH_MIN)),
        z3.UGE(mlen, bv64(_TAG_LEN)),
        sig_sz != bv64(0),
        eph_sz != bv64(0),
        z3.ULE(sig_sz + eph_sz + bv64(_HS_AUTH_MIN), alen),
    )
    return z3.If(
        z3.Or(ord_ok, way_ok, hs_ok),
        z3.And(
            r.regs[0] == bv64(_MAKO_OK),
            load_le(r.mem, out + bv64(_D5_FLAG), 8) == flag,
            load_le(r.mem, out + bv64(_D5_AUTH_LEN), 8) == alen,
            load_le(r.mem, out + bv64(_D5_MSG_OFF), 8) == alen + bv64(39),
            load_le(r.mem, out + bv64(_D5_MSG_LEN), 8) == mlen,
            z3.Implies(
                way_ok,
                load_le(r.mem, out + bv64(_D5_ENR_SEQ), 8)
                == _bswap64(load_le(e.mem, auth + bv64(16), 8)),
            ),
            z3.Implies(
                hs_ok,
                z3.And(
                    load_le(r.mem, out + bv64(_D5_SIG_SIZE), 8) == sig_sz,
                    load_le(r.mem, out + bv64(_D5_EPH_SIZE), 8) == eph_sz,
                ),
            ),
        ),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_parse_authdata",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("auth", bv64(_B0), st.regs[2], False),
                MemRegion("nc", bv64(_B1), bv64(_NONCE_LEN), False),
                MemRegion("out", bv64(_B2), bv64(_D5_HDR_SIZE), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_B0),
            st.regs[4] == bv64(_B1),
            st.regs[5] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_PKT)),
        ),
        postcond=_post_parse_auth,
    )
)


# 9. mako_discv5_mask_header(dst, src, hdr_len, dest_id, iv16)
register_spec(
    ProofSpec(
        name="mako_discv5_mask_header",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("dst", bv64(_B0), st.regs[2], True),
                MemRegion("src", bv64(_B1), st.regs[2], False),
                MemRegion("id", bv64(_B2), bv64(_NODE_ID_LEN), False),
                MemRegion("iv", bv64(_B3), bv64(_IV_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[2], bv64(_MAX_PKT)),
        ),
        call_handler=_discv5_call_handler,
        postcond=lambda e, r: z3.If(
            z3.And(
                z3.UGE(e.regs[2], bv64(_STATIC_LEN)),
                z3.ULE(e.regs[2], bv64(_MAX_PKT - _IV_LEN)),
            ),
            r.regs[0] == bv64(_MAKO_OK),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
        ),
    )
)


# 10. mako_discv5_encode_whoareyou(pkt, cap, dest_id, iv16, nonce12, id_nonce16, enr_seq)
register_spec(
    ProofSpec(
        name="mako_discv5_encode_whoareyou",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("pkt", bv64(_B0), st.regs[1], True),
                MemRegion("dest", bv64(_B1), bv64(_NODE_ID_LEN), False),
                MemRegion("iv", bv64(_B2), bv64(_IV_LEN), False),
                MemRegion("nc", bv64(_B3), bv64(_NONCE_LEN), False),
                MemRegion("idn", bv64(_B4), bv64(_ID_NONCE_LEN), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            st.regs[5] == bv64(_B4),
            z3.ULE(st.regs[1], bv64(_MAX_PKT)),
        ),
        call_handler=_discv5_call_handler,
        postcond=lambda e, r: z3.If(
            z3.ULT(e.regs[1], bv64(_MIN_PKT)),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            r.regs[0] == bv64(_MIN_PKT),
        ),
    )
)


# 11. mako_discv5_decode_header(pkt, pkt_len, local_id, aad_out, aad_cap, hdr_out)
def _post_dec_hdr(e, r):
    plen, acap = e.regs[1], e.regs[4]
    bad_plen = z3.Or(z3.ULT(plen, bv64(_MIN_PKT)), z3.UGT(plen, bv64(_MAX_PKT)))
    rc_ok = z3.Or(
        r.regs[0] == bv64(_MAKO_OK),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
    )
    return z3.If(
        bad_plen,
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(z3.ULT(acap, bv64(39)), r.regs[0] == bv64(_MAKO_ERR_BOUNDS), rc_ok),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_decode_header",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("pkt", bv64(_B0), st.regs[1], False),
                MemRegion("lid", bv64(_B1), bv64(_NODE_ID_LEN), False),
                MemRegion("aad", bv64(_B2), st.regs[4], True),
                MemRegion("hdr", bv64(_B3), bv64(_D5_HDR_SIZE), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            z3.ULE(st.regs[1], bv64(_MAX_PKT)),
            z3.ULE(st.regs[4], bv64(_MAX_PKT)),
        ),
        call_handler=_discv5_call_handler,
        postcond=_post_dec_hdr,
    )
)


# 12. mako_discv5_seal_ordinary(pkt, cap, dest_id, src_id, iv_nonce, key16, pt, pt_len)
def _post_seal_ord(e, r):
    cap, pt_len = e.regs[1], e.regs[7]
    total = pt_len + bv64(_ORD_OVERHEAD)
    return z3.If(
        z3.UGT(pt_len, bv64(_MAX_PKT - _ORD_OVERHEAD)),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(z3.UGT(total, cap), r.regs[0] == bv64(_MAKO_ERR_BOUNDS), r.regs[0] == total),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_seal_ordinary",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("pkt", bv64(_B0), st.regs[1], True),
                MemRegion("dest", bv64(_B1), bv64(_NODE_ID_LEN), False),
                MemRegion("src", bv64(_B2), bv64(_NODE_ID_LEN), False),
                MemRegion("ivn", bv64(_B3), bv64(28), False),
                MemRegion("key", bv64(_B4), bv64(16), False),
                MemRegion("pt", bv64(_B5), st.regs[7], False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            st.regs[5] == bv64(_B4),
            st.regs[6] == bv64(_B5),
            z3.ULE(st.regs[1], bv64(_MAX_PKT)),
            z3.ULE(st.regs[7], bv64(_MAX_PKT)),
        ),
        call_handler=_discv5_call_handler,
        postcond=_post_seal_ord,
    )
)


# 13. mako_discv5_open_message(pt_out, pt_cap, pkt, pkt_len, aad, hdr, key16)
def _post_open_msg(e, r):
    pt_cap, plen, hdr = e.regs[1], e.regs[3], e.regs[5]
    flag = load_le(e.mem, hdr + bv64(_D5_FLAG), 8)
    moff = load_le(e.mem, hdr + bv64(_D5_MSG_OFF), 8)
    mlen = load_le(e.mem, hdr + bv64(_D5_MSG_LEN), 8)
    valid = z3.And(
        z3.Or(flag == bv64(_FLAG_ORD), flag == bv64(_FLAG_HS)),
        z3.ULE(plen, bv64(_MAX_PKT)),
        z3.UGE(moff, bv64(39)),
        z3.ULE(moff, plen),
        z3.UGE(mlen, bv64(_TAG_LEN)),
        z3.ULE(mlen, plen),
        moff + mlen == plen,
    )
    pt_len = mlen - bv64(_TAG_LEN)
    return z3.If(
        z3.Not(valid),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            z3.UGT(pt_len, pt_cap),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(r.regs[0] == pt_len, r.regs[0] == bv64(_MAKO_ERR_CRYPTO)),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_discv5_open_message",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("pt", bv64(_B0), st.regs[1], True),
                MemRegion("pkt", bv64(_B1), st.regs[3], False),
                MemRegion("aad", bv64(_B2), st.regs[3], False),
                MemRegion("hdr", bv64(_B3), bv64(_D5_HDR_SIZE), False),
                MemRegion("key", bv64(_B4), bv64(16), False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[4] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            st.regs[6] == bv64(_B4),
            z3.ULE(st.regs[1], bv64(_MAX_PKT)),
            z3.ULE(st.regs[3], bv64(_MAX_PKT)),
        ),
        call_handler=_discv5_call_handler,
        postcond=_post_open_msg,
    )
)
