"""Formal machine-code Z3 specs for src/proof/proposer/tee_registrar.S (10 functions).

Verifies Nitro TEE Registrar CBOR/COSE_Sign1 parsing, TBS construction,
CRL host & chain evaluation, secp256k1 signer derivation, and
SignerReconciler safety invariants.
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4010_0000)
_C_BASE = bv64(0x4020_0000)
_D_BASE = bv64(0x4030_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_BOUNDS = bv64((1 << 64) - 4)
_ERR_CRYPTO = bv64((1 << 64) - 15)

_REG_MAX_CERTS = 8
_REG_MAX_SLOTS = 32
_REG_MAX_HOST = 256
_P384_SIG_LEN = 96
_TBS_HDR_LEN = 18

_OBS_RESOLVED = 0
_OBS_UNREACH = 1
_ACT_REGISTER = 1
_ACT_DEREGISTER = 2
_ACT_DEFER = 4


# 1. mako_cbor_read_head(buf, len, off, out) -> i64
def _setup_cbh(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    st.regions.append(MemRegion("buf", _A_BASE, bv64(0x10000), False))
    st.regions.append(MemRegion("out", _B_BASE, bv64(32), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000)))


def _post_cbh(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    maj = load_le(st.mem, _B_BASE + bv64(0), 8)
    hlen = load_le(st.mem, _B_BASE + bv64(16), 8)
    indef = load_le(st.mem, _B_BASE + bv64(24), 8)
    return z3.And(
        z3.Or(ret == _MAKO_OK, ret == _ERR_BOUNDS, ret == _ERR_INVALID),
        z3.Implies(z3.UGE(e.regs[2], e.regs[1]), ret == _ERR_BOUNDS),
        z3.Implies(
            ret == _MAKO_OK,
            z3.And(
                z3.ULT(maj, bv64(8)),
                z3.Or(indef == bv64(0), indef == bv64(1)),
                z3.Or(
                    hlen == bv64(1),
                    hlen == bv64(2),
                    hlen == bv64(3),
                    hlen == bv64(5),
                    hlen == bv64(9),
                ),
                z3.ULE(e.regs[2] + hlen, e.regs[1]),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_cbor_read_head",
    setup=_setup_cbh,
    postcond=_post_cbh,
))


# 2. mako_cbor_parse_bstr(buf, len, off, out_data_off, out_end) -> i64
def _setup_bstr(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    st.regs[4] = _C_BASE
    st.regions.append(MemRegion("buf", _A_BASE, bv64(0x10000), False))
    st.regions.append(MemRegion("doff", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("end", _C_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000)))
    st.path_conds.append(z3.ULE(st.regs[2], st.regs[1]))


def _ch_bstr(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_cbor_read_head":
        buf_len = st.regs[1]
        off = st.regs[2]
        out_hdr = st.regs[3]
        check_mem_access(st, out_hdr, 32, True, obligations, f"cbh_out_0x{st.pc:x}")
        rc = z3.BitVec(f"cbh_rc_{st.steps}", 64)
        maj = z3.BitVec(f"cbh_maj_{st.steps}", 64)
        val = z3.BitVec(f"cbh_val_{st.steps}", 64)
        hlen = z3.BitVec(f"cbh_hlen_{st.steps}", 64)
        indef = z3.BitVec(f"cbh_indef_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == _MAKO_OK, rc == _ERR_BOUNDS, rc == _ERR_INVALID)
        )
        st.path_conds.append(
            z3.Implies(
                rc == _MAKO_OK,
                z3.And(
                    z3.Or(
                        hlen == bv64(1),
                        hlen == bv64(2),
                        hlen == bv64(3),
                        hlen == bv64(5),
                        hlen == bv64(9),
                    ),
                    z3.ULE(off + hlen, buf_len),
                ),
            )
        )
        clobber_caller_saved(st, f"cbh_{st.steps}")
        st.mem = store_le(st.mem, out_hdr + bv64(0), maj, 8)
        st.mem = store_le(st.mem, out_hdr + bv64(8), val, 8)
        st.mem = store_le(st.mem, out_hdr + bv64(16), hlen, 8)
        st.mem = store_le(st.mem, out_hdr + bv64(24), indef, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_bstr(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    doff = load_le(st.mem, _B_BASE, 8)
    end = load_le(st.mem, _C_BASE, 8)
    return z3.And(
        z3.Or(ret == _MAKO_OK, ret == _ERR_INVALID, ret == _ERR_BOUNDS),
        z3.Implies(
            ret == _MAKO_OK,
            z3.And(
                z3.UGT(doff, e.regs[2]),
                z3.ULE(doff, end),
                z3.ULE(end, e.regs[1]),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_cbor_parse_bstr",
    setup=_setup_bstr,
    call_handler=_ch_bstr,
    postcond=_post_bstr,
))


# 3. mako_cose_check_nitro_prot(buf, len, off) -> i64
def _setup_prot(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("buf", _A_BASE, bv64(0x10000), False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000)))


def _post_prot(e: SymState, st: SymState) -> z3.BoolRef:
    buf_len, off = e.regs[1], e.regs[2]
    has5 = z3.And(z3.ULE(off, buf_len), z3.UGE(buf_len - off, bv64(5)))
    b0 = load_le(st.mem, _A_BASE + off, 1)
    b1 = load_le(st.mem, _A_BASE + off + bv64(1), 1)
    b2 = load_le(st.mem, _A_BASE + off + bv64(2), 1)
    b3 = load_le(st.mem, _A_BASE + off + bv64(3), 1)
    b4 = load_le(st.mem, _A_BASE + off + bv64(4), 1)
    exact = z3.And(
        b0 == z3.BitVecVal(0x44, 8),
        b1 == z3.BitVecVal(0xA1, 8),
        b2 == z3.BitVecVal(0x01, 8),
        b3 == z3.BitVecVal(0x38, 8),
        b4 == z3.BitVecVal(0x22, 8),
    )
    return z3.If(
        z3.Not(has5),
        st.regs[0] == _ERR_BOUNDS,
        z3.If(exact, st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_CRYPTO),
    )


register_spec(ProofSpec(
    name="mako_cose_check_nitro_prot",
    setup=_setup_prot,
    postcond=_post_prot,
))


# 4. mako_cose_parse_sign1(buf, len, out) -> i64
def _setup_sign1(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("buf", _A_BASE, bv64(0x10000), False))
    st.regions.append(MemRegion("out", _B_BASE, bv64(64), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000)))


def _ch_sign1(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_cose_check_nitro_prot":
        buf_len, off = st.regs[1], st.regs[2]
        rc = z3.BitVec(f"prot_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == _MAKO_OK, rc == _ERR_BOUNDS, rc == _ERR_CRYPTO)
        )
        st.path_conds.append(
            z3.Implies(
                rc == _MAKO_OK,
                z3.And(z3.ULE(off, buf_len), z3.UGE(buf_len - off, bv64(5))),
            )
        )
        clobber_caller_saved(st, f"prot_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_cbor_parse_bstr":
        buf_len, off = st.regs[1], st.regs[2]
        p_doff, p_end = st.regs[3], st.regs[4]
        check_mem_access(st, p_doff, 8, True, obligations, f"bs_doff_0x{st.pc:x}")
        check_mem_access(st, p_end, 8, True, obligations, f"bs_end_0x{st.pc:x}")
        rc = z3.BitVec(f"bs_rc_{st.steps}", 64)
        doff = z3.BitVec(f"bs_doff_{st.steps}", 64)
        end = z3.BitVec(f"bs_end_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == _MAKO_OK, rc == _ERR_INVALID, rc == _ERR_BOUNDS)
        )
        st.path_conds.append(
            z3.Implies(
                rc == _MAKO_OK,
                z3.And(z3.UGT(doff, off), z3.ULE(doff, end), z3.ULE(end, buf_len)),
            )
        )
        clobber_caller_saved(st, f"bs_{st.steps}")
        st.mem = store_le(st.mem, p_doff, doff, 8)
        st.mem = store_le(st.mem, p_end, end, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_sign1(e: SymState, st: SymState) -> z3.BoolRef:
    buf_len = e.regs[1]
    ret = st.regs[0]
    pay_tlv = load_le(st.mem, _B_BASE + bv64(16), 8)
    pay_doff = load_le(st.mem, _B_BASE + bv64(24), 8)
    pay_dlen = load_le(st.mem, _B_BASE + bv64(32), 8)
    sig_doff = load_le(st.mem, _B_BASE + bv64(40), 8)
    tbs_len = load_le(st.mem, _B_BASE + bv64(48), 8)
    return z3.And(
        z3.Or(
            ret == _MAKO_OK,
            ret == _ERR_INVALID,
            ret == _ERR_BOUNDS,
            ret == _ERR_CRYPTO,
        ),
        z3.Implies(buf_len == bv64(0), ret == _ERR_INVALID),
        z3.Implies(
            ret == _MAKO_OK,
            z3.And(
                z3.ULT(pay_tlv, pay_doff),
                z3.ULE(pay_doff + pay_dlen, buf_len),
                sig_doff + bv64(_P384_SIG_LEN) == buf_len,
                tbs_len == (pay_doff + pay_dlen - pay_tlv) + bv64(_TBS_HDR_LEN),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_cose_parse_sign1",
    setup=_setup_sign1,
    call_handler=_ch_sign1,
    postcond=_post_sign1,
))


# 5. mako_cose_build_tbs(att, att_len, parsed, out, out_cap) -> i64
def _setup_tbs(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _C_BASE
    st.regs[3] = _B_BASE
    st.regions.append(MemRegion("att", _A_BASE, bv64(0x10000), False))
    st.regions.append(MemRegion("parsed", _C_BASE, bv64(64), False))
    st.regions.append(MemRegion("out", _B_BASE, bv64(0x10000), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(0x10000)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(0x10000)))


def _ch_tbs(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"tbs_dst_0x{st.pc:x}",
            z3.Implies(
                pc,
                z3.And(
                    z3.UGE(dst, _B_BASE + bv64(_TBS_HDR_LEN)),
                    z3.ULE(dst + n, _B_BASE + bv64(0x10000)),
                ),
            ),
        ))
        obligations.append((
            f"tbs_src_0x{st.pc:x}",
            z3.Implies(
                pc,
                z3.And(z3.UGE(src, _A_BASE), z3.ULE(src + n, _A_BASE + bv64(0x10000))),
            ),
        ))
        clobber_caller_saved(st, f"copy_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_tbs(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    hdr0 = load_le(st.mem, _B_BASE + bv64(0), 8)
    hdr1 = load_le(st.mem, _B_BASE + bv64(8), 8)
    hdr2 = load_le(st.mem, _B_BASE + bv64(16), 2)
    exp0 = int.from_bytes(b"\x84\x6aSignat", "little")
    exp1 = int.from_bytes(b"ure1\x44\xa1\x01\x38", "little")
    exp2 = int.from_bytes(b"\x22\x40", "little")
    return z3.Or(
        ret == _ERR_INVALID,
        ret == _ERR_BOUNDS,
        z3.And(
            z3.UGE(ret, bv64(_TBS_HDR_LEN)),
            z3.ULE(ret, e.regs[4]),
            hdr0 == bv64(exp0),
            hdr1 == bv64(exp1),
            hdr2 == z3.BitVecVal(exp2, 16),
        ),
    )


register_spec(ProofSpec(
    name="mako_cose_build_tbs",
    setup=_setup_tbs,
    call_handler=_ch_tbs,
    postcond=_post_tbs,
))


# 6. mako_reg_crl_host_allowed(host, len) -> u64
def _setup_crl_host(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("host", _A_BASE, bv64(512), False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(512)))


def _post_crl_host(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    return z3.And(
        z3.Or(ret == bv64(0), ret == bv64(1)),
        z3.Implies(z3.ULT(e.regs[1], bv64(27)), ret == bv64(0)),
        z3.Implies(z3.UGT(e.regs[1], bv64(_REG_MAX_HOST)), ret == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_reg_crl_host_allowed",
    setup=_setup_crl_host,
    loops=(
        LoopInvariant(
            label=".Lch_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == e.regs[1],
                z3.UGE(e.regs[1], bv64(27)),
                z3.ULE(e.regs[1], bv64(_REG_MAX_HOST)),
                st.regs[6] == e.regs[1] - bv64(27),
                z3.ULE(st.regs[7], st.regs[6]),
            ),
            variant=lambda e, st: st.regs[6] - st.regs[7],
            havoc_regs=(7, 10, 11),
        ),
    ),
    postcond=_post_crl_host,
))


# 7. mako_reg_eval_crl_chain(certs, count, now_ts, out_rev, out_err) -> i64
def _setup_eval_crl(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    st.regs[4] = _C_BASE
    st.regions.append(MemRegion("certs", _A_BASE, bv64(_REG_MAX_CERTS * 64), False))
    st.regions.append(MemRegion("out_rev", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_err", _C_BASE, bv64(8), True))


def _post_eval_crl(e: SymState, st: SymState) -> z3.BoolRef:
    cnt = e.regs[1]
    ret = st.regs[0]
    rev = load_le(st.mem, _B_BASE, 8)
    err = load_le(st.mem, _C_BASE, 8)
    return z3.If(
        z3.UGT(cnt, bv64(_REG_MAX_CERTS)),
        ret == _ERR_BOUNDS,
        z3.And(
            z3.ULE(rev + err, cnt),
            z3.If(
                rev != bv64(0),
                ret == _ERR_CRYPTO,
                z3.If(err != bv64(0), ret == _ERR_INVALID, ret == _MAKO_OK),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_reg_eval_crl_chain",
    setup=_setup_eval_crl,
    loops=(
        LoopInvariant(
            label=".Lce_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == _B_BASE,
                st.regs[4] == _C_BASE,
                z3.ULE(e.regs[1], bv64(_REG_MAX_CERTS)),
                z3.ULE(st.regs[5], e.regs[1]),
                z3.ULE(st.regs[6] + st.regs[7], st.regs[5]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 10, 11, 12),
        ),
    ),
    postcond=_post_eval_crl,
))


# 8. mako_reg_signer_from_pub65(pub65, len, out_addr20) -> i64
def _setup_signer_pub65(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("pub65", _A_BASE, bv64(128), False))
    st.regions.append(MemRegion("out_addr", _B_BASE, bv64(20), True))


def _ch_signer_pub65(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kout_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"kin_0x{st.pc:x}")
        clobber_caller_saved(st, f"k_{st.steps}")
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"adst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"asrc_0x{st.pc:x}")
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_signer_pub65(e: SymState, st: SymState) -> z3.BoolRef:
    b0 = load_le(e.mem, _A_BASE, 1)
    ok = z3.And(e.regs[1] == bv64(65), b0 == z3.BitVecVal(0x04, 8))
    return z3.If(ok, st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_INVALID)


register_spec(ProofSpec(
    name="mako_reg_signer_from_pub65",
    setup=_setup_signer_pub65,
    call_handler=_ch_signer_pub65,
    postcond=_post_signer_pub65,
))


# 9. mako_reg_reconcile_slot(slot, grace_ttl, any_unresolved, crl_clean) -> u64
def _setup_rslot(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("slot", _A_BASE, bv64(64), True))


def _post_rslot(e: SymState, st: SymState) -> z3.BoolRef:
    any_unres, crl_clean = e.regs[2], e.regs[3]
    obs = load_le(e.mem, _A_BASE + bv64(40), 8)
    onchain = load_le(e.mem, _A_BASE + bv64(32), 8)
    ret = st.regs[0]
    act = load_le(st.mem, _A_BASE + bv64(56), 8)
    return z3.And(
        act == ret,
        z3.ULE(ret, bv64(_ACT_DEFER)),
        z3.Implies(crl_clean == bv64(0), ret != bv64(_ACT_REGISTER)),
        z3.Implies(
            z3.And(
                crl_clean == bv64(0),
                obs == bv64(_OBS_RESOLVED),
                onchain != bv64(0),
            ),
            ret == bv64(_ACT_DEREGISTER),
        ),
        z3.Implies(
            z3.And(any_unres != bv64(0), obs == bv64(_OBS_UNREACH)),
            ret != bv64(_ACT_DEREGISTER),
        ),
    )


register_spec(ProofSpec(
    name="mako_reg_reconcile_slot",
    setup=_setup_rslot,
    postcond=_post_rslot,
))


# 10. mako_reg_reconcile_batch(slots, count, grace_ttl, crl_clean, out_reg, out_dereg) -> i64
def _setup_rbatch(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[4] = _B_BASE
    st.regs[5] = _C_BASE
    st.regions.append(MemRegion("slots", _A_BASE, bv64(_REG_MAX_SLOTS * 64), True))
    st.regions.append(MemRegion("out_reg", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("out_dereg", _C_BASE, bv64(8), True))


def _saved_rbatch(e: SymState, st: SymState) -> z3.BoolRef:
    sp = e.sp - bv64(96)
    return z3.And(
        st.sp == sp,
        load_le(st.mem, sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp + bv64(72), 8) == e.regs[26],
        load_le(st.mem, sp + bv64(80), 8) == e.regs[27],
        load_le(st.mem, sp + bv64(88), 8) == e.regs[28],
    )


def _ch_rbatch(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_reg_reconcile_slot":
        slot, crl_clean = st.regs[0], st.regs[3]
        check_mem_access(st, slot, 64, True, obligations, f"rslot_0x{st.pc:x}")
        act = z3.BitVec(f"rslot_act_{st.steps}", 64)
        st.path_conds.append(z3.ULE(act, bv64(_ACT_DEFER)))
        st.path_conds.append(
            z3.Implies(crl_clean == bv64(0), act != bv64(_ACT_REGISTER))
        )
        clobber_caller_saved(st, f"rslot_{st.steps}")
        st.regs[0] = act
        return
    raise AssertionError(f"unexpected target {target}")


def _post_rbatch(e: SymState, st: SymState) -> z3.BoolRef:
    cnt, crl_clean = e.regs[1], e.regs[3]
    ret = st.regs[0]
    nreg = load_le(st.mem, _B_BASE, 8)
    ndereg = load_le(st.mem, _C_BASE, 8)
    return z3.If(
        z3.UGT(cnt, bv64(_REG_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.And(
            ret == _MAKO_OK,
            z3.ULE(nreg + ndereg, cnt),
            z3.Implies(crl_clean == bv64(0), nreg == bv64(0)),
        ),
    )


register_spec(ProofSpec(
    name="mako_reg_reconcile_batch",
    setup=_setup_rbatch,
    call_handler=_ch_rbatch,
    loops=(
        LoopInvariant(
            label=".Lrb_scan",
            invariant=lambda e, st: z3.And(
                _saved_rbatch(e, st),
                st.regs[19] == _A_BASE,
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == _B_BASE,
                st.regs[24] == _C_BASE,
                z3.ULE(e.regs[1], bv64(_REG_MAX_SLOTS)),
                z3.ULE(st.regs[6], e.regs[1]),
                z3.Or(st.regs[25] == bv64(0), st.regs[25] == bv64(1)),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 25),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lrb_apply",
            invariant=lambda e, st: z3.And(
                _saved_rbatch(e, st),
                st.regs[19] == _A_BASE,
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == _B_BASE,
                st.regs[24] == _C_BASE,
                z3.ULE(e.regs[1], bv64(_REG_MAX_SLOTS)),
                z3.ULE(st.regs[27], e.regs[1]),
                z3.ULE(st.regs[26] + st.regs[28], st.regs[27]),
                z3.Implies(e.regs[3] == bv64(0), st.regs[26] == bv64(0)),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[27],
            havoc_regs=tuple(range(19)) + (26, 27, 28, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=_post_rbatch,
))
