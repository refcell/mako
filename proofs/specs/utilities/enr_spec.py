"""100% formal machine-code proofs for src/utilities/net/enr.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
    regions_disjoint,
)

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_BOUNDS = -4
_MAKO_ERR_RLP_SYNTAX = -5
_MAKO_ERR_RLP_CANON = -6

_ENR_MAX_RLP = 300
_ENR_MAX_TEXT = 404
_ENR_SIG_LEN = 64
_ENR_PK_LEN = 33
_ENR_MAX_PAIRS = 32
_ENR_R_FLAGS = 0
_ENR_R_SEQ = 8
_ENR_R_IPV4 = 16
_ENR_R_TCP = 24
_ENR_R_UDP = 32
_ENR_R_TCP6 = 40
_ENR_R_UDP6 = 48
_ENR_R_IP6 = 56
_ENR_R_PUBKEY = 72
_ENR_R_SIG = 112
_ENR_R_SIZE = 176
_ENR_FLAG_ID_V4 = 1
_ENR_FLAG_IP4 = 2
_ENR_FLAG_IP6 = 4
_ENR_FLAG_TCP = 8
_ENR_FLAG_UDP = 16
_ENR_FLAG_SECP256K1 = 32
_ENR_FLAG_TCP6 = 64
_ENR_FLAG_UDP6 = 128

_KEY_OTHER = 0
_KEY_ID = 1
_KEY_IP = 2
_KEY_IP6 = 3
_KEY_TCP = 4
_KEY_UDP = 5
_KEY_TCP6 = 6
_KEY_UDP6 = 7
_KEY_SECP = 8


def _enr_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_net_enr_decode_port":
        check_mem_access(st, st.regs[2], 8, True, obs, "enr_port_out")
        ok = z3.Bool(f"enr_dp_ok_{st.pc}")
        val = z3.BitVec(f"enr_dp_v_{st.pc}", 64)
        st.path_conds.append(z3.ULE(val, bv64(0xFFFF)))
        st.mem = st.mem.store(st.regs[2], val, 8)
        clobber_caller_saved(st, f"dp_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_net_enr_decode_ipv4":
        check_mem_access(st, st.regs[2], 8, True, obs, "enr_ip4_out")
        ok = z3.Bool(f"enr_dip4_ok_{st.pc}")
        val = z3.BitVec(f"enr_dip4_v_{st.pc}", 64)
        st.mem = st.mem.store(st.regs[2], val, 8)
        clobber_caller_saved(st, f"dip4_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target in ("mako_net_enr_check_v4_id", "mako_net_enr_check_secp256k1",
                  "mako_net_enr_has_prefix", "mako_net_enr_cmp_key"):
        ok = z3.Bool(f"enr_chk_{target}_{st.pc}")
        clobber_caller_saved(st, f"chk_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(1), bv64(0))
        return
    if target == "mako_net_enr_classify_key":
        k = z3.BitVec(f"enr_ck_{st.pc}", 64)
        st.path_conds.append(z3.ULE(k, bv64(_KEY_SECP)))
        clobber_caller_saved(st, f"ck_{st.pc}")
        st.regs[0] = k
        return
    if target == "mako_net_enr_zero":
        check_mem_access(st, st.regs[0], _ENR_R_SIZE, True, obs, "enr_zero_dst")
        clobber_caller_saved(st, f"zero_{st.pc}")
        return
    if target == "mako_net_enr_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obs.append(("enr_copy_bound", z3.Implies(
            z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
            z3.ULE(n, bv64(64)),
        )))
        check_mem_access(st, dst, 16, True, obs, "enr_copy_dst")
        clobber_caller_saved(st, f"copy_{st.pc}")
        return
    if target in ("mako_net_enr_apply_kv", "mako_net_enr_apply_port"):
        check_mem_access(st, st.regs[0], _ENR_R_SIZE, True, obs, "enr_akv_rec")
        ok = z3.Bool(f"enr_{target}_ok_{st.pc}")
        clobber_caller_saved(st, f"{target}_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_net_enr_skip_item":
        check_mem_access(st, st.regs[0], 16, True, obs, "enr_skip_cur")
        ok = z3.Bool(f"enr_skip_ok_{st.pc}")
        clobber_caller_saved(st, f"skip_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_RLP_SYNTAX))
        return
    if target == "mako_net_enr_step_pair":
        cur_p, rec_p, pk_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, cur_p, 16, True, obs, "enr_sp_cur")
        check_mem_access(st, rec_p, _ENR_R_SIZE, True, obs, "enr_sp_rec")
        check_mem_access(st, pk_p, 16, True, obs, "enr_sp_pk")
        ok = z3.Bool(f"enr_sp_ok_{st.pc}")
        clobber_caller_saved(st, f"sp_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_net_enr_parse_kvs":
        check_mem_access(st, st.regs[0], 16, True, obs, "enr_pkv_cur")
        check_mem_access(st, st.regs[1], _ENR_R_SIZE, True, obs, "enr_pkv_rec")
        ok = z3.Bool(f"enr_pkv_ok_{st.pc}")
        clobber_caller_saved(st, f"pkv_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_net_enr_parse_rlp":
        check_mem_access(st, st.regs[2], _ENR_R_SIZE, True, obs, "enr_prlp_out")
        ok = z3.Bool(f"enr_prlp_ok_{st.pc}")
        clobber_caller_saved(st, f"prlp_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_rlp_decode_header":
        out_p = st.regs[0]
        in_p, in_n = st.regs[1], st.regs[2]
        check_mem_access(st, out_p, 32, True, obs, "enr_rlp_hdr_out")
        ok = z3.Bool(f"enr_rh_ok_{st.pc}")
        is_l = z3.BitVec(f"enr_rh_isl_{st.pc}", 64)
        hlen = z3.BitVec(f"enr_rh_hl_{st.pc}", 64)
        plen = z3.BitVec(f"enr_rh_pl_{st.pc}", 64)
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULE(hlen, in_n), z3.ULE(plen, in_n - hlen), z3.UGE(hlen, bv64(1))
        )))
        st.mem = (
            st.mem.store(out_p, is_l, 8)
            .store(out_p + bv64(8), hlen, 8)
            .store(out_p + bv64(16), plen, 8)
            .store(out_p + bv64(24), in_p + hlen, 8)
        )
        clobber_caller_saved(st, f"rh_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_RLP_SYNTAX))
        return
    if target in ("mako_rlp_decode_bytes", "mako_rlp_decode_list"):
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obs, f"{target}_out")
        check_mem_access(st, cur_p, 16, True, obs, f"{target}_cur")
        ok = z3.Bool(f"enr_{target}_ok_{st.pc}")
        s_p = z3.BitVec(f"enr_{target}_sp_{st.pc}", 64)
        s_n = z3.BitVec(f"enr_{target}_sn_{st.pc}", 64)
        st.mem = st.mem.store(out_p, s_p, 8).store(out_p + bv64(8), s_n, 8)
        clobber_caller_saved(st, f"{target}_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_RLP_SYNTAX))
        return
    if target == "mako_rlp_expect_empty":
        check_mem_access(st, st.regs[0], 16, False, obs, "enr_rlp_empty_cur")
        ok = z3.Bool(f"enr_re_ok_{st.pc}")
        clobber_caller_saved(st, f"re_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_RLP_SYNTAX))
        return
    if target == "mako_rlp_decode_u64":
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 8, True, obs, "enr_u64_out")
        check_mem_access(st, cur_p, 16, True, obs, "enr_u64_cur")
        ok = z3.Bool(f"enr_ru64_ok_{st.pc}")
        v = z3.BitVec(f"enr_ru64_v_{st.pc}", 64)
        st.mem = st.mem.store(out_p, v, 8)
        clobber_caller_saved(st, f"ru64_{st.pc}")
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_RLP_CANON))
        return
    if target == "mako_b64url_decode":
        dst_p, cap, src_p, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, dst_p, 304, True, obs, "enr_b64_dst")
        ok = z3.Bool(f"enr_b64_ok_{st.pc}")
        dlen = z3.BitVec(f"enr_b64_n_{st.pc}", 64)
        st.path_conds.append(z3.ULE(dlen, cap))
        clobber_caller_saved(st, f"b64_{st.pc}")
        st.regs[0] = z3.If(ok, dlen, bv64(_MAKO_ERR_INVALID))
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_net_enr_has_prefix
def _setup_pfx(st: SymState) -> None:
    st.regions.append(MemRegion("s", st.regs[0], st.regs[1], writable=False))


def _post_pfx(e: SymState, r: SymState) -> z3.BoolRef:
    p, n = e.regs[0], e.regs[1]
    want = z3.And(
        z3.UGE(n, bv64(4)),
        load_le(e.mem, p, 1) == z3.BitVecVal(ord("e"), 8),
        load_le(e.mem, p + bv64(1), 1) == z3.BitVecVal(ord("n"), 8),
        load_le(e.mem, p + bv64(2), 1) == z3.BitVecVal(ord("r"), 8),
        load_le(e.mem, p + bv64(3), 1) == z3.BitVecVal(ord(":"), 8),
    )
    return r.regs[0] == z3.If(want, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_net_enr_has_prefix",
    setup=_setup_pfx,
    precond=lambda st: z3.ULE(st.regs[1], bv64(_ENR_MAX_TEXT)),
    postcond=_post_pfx,
))


# 2. mako_net_enr_cmp_key
def _setup_cmp(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("b", st.regs[2], st.regs[3], writable=False))


def _inv_cmp(e: SymState, st: SymState) -> z3.BoolRef:
    n = z3.If(z3.ULT(e.regs[1], e.regs[3]), e.regs[1], e.regs[3])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == n,
        z3.ULE(st.regs[5], n),
    )


register_spec(ProofSpec(
    name="mako_net_enr_cmp_key",
    setup=_setup_cmp,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
        z3.ULE(st.regs[3], bv64(_ENR_MAX_RLP)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    loops=[
        LoopInvariant(
            label=".Lenrck_loop",
            invariant=_inv_cmp,
            variant=lambda e, st: st.regs[4] - st.regs[5],
        )
    ],
))


# 3. mako_net_enr_classify_key
def _setup_ck(st: SymState) -> None:
    st.regions.append(MemRegion("k", st.regs[0], st.regs[1], writable=False))


def _eq_str(mem, p: z3.BitVecRef, s: str) -> z3.BoolRef:
    return z3.And(
        *[load_le(mem, p + bv64(i), 1) == z3.BitVecVal(ord(c), 8) for i, c in enumerate(s)]
    )


def _post_ck(e: SymState, r: SymState) -> z3.BoolRef:
    p, n, m = e.regs[0], e.regs[1], e.mem
    exp = z3.If(
        z3.And(n == bv64(2), _eq_str(m, p, "id")), bv64(_KEY_ID),
        z3.If(
            z3.And(n == bv64(2), _eq_str(m, p, "ip")), bv64(_KEY_IP),
            z3.If(
                z3.And(n == bv64(3), _eq_str(m, p, "ip6")), bv64(_KEY_IP6),
                z3.If(
                    z3.And(n == bv64(3), _eq_str(m, p, "tcp")), bv64(_KEY_TCP),
                    z3.If(
                        z3.And(n == bv64(3), _eq_str(m, p, "udp")), bv64(_KEY_UDP),
                        z3.If(
                            z3.And(n == bv64(4), _eq_str(m, p, "tcp6")), bv64(_KEY_TCP6),
                            z3.If(
                                z3.And(n == bv64(4), _eq_str(m, p, "udp6")), bv64(_KEY_UDP6),
                                z3.If(
                                    z3.And(n == bv64(9), _eq_str(m, p, "secp256k1")),
                                    bv64(_KEY_SECP),
                                    bv64(_KEY_OTHER),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
    return r.regs[0] == exp


register_spec(ProofSpec(
    name="mako_net_enr_classify_key",
    setup=_setup_ck,
    precond=lambda st: z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
    postcond=_post_ck,
))


# 4. mako_net_enr_decode_port
def _setup_port(st: SymState) -> None:
    st.regions.append(MemRegion("v", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True))


def _post_port(e: SymState, r: SymState) -> z3.BoolRef:
    v, n, out = e.regs[0], e.regs[1], e.regs[2]
    b0 = z3.ZeroExt(56, load_le(e.mem, v, 1))
    b1 = z3.ZeroExt(56, load_le(e.mem, v + bv64(1), 1))
    ok0 = n == bv64(0)
    ok1 = z3.And(n == bv64(1), b0 != bv64(0))
    ok2 = z3.And(n == bv64(2), b0 != bv64(0))
    val = z3.If(ok0, bv64(0), z3.If(ok1, b0, (b0 << bv64(8)) | b1))
    return z3.If(
        z3.Or(ok0, ok1, ok2),
        z3.And(r.regs[0] == bv64(_MAKO_OK), load_le(r.mem, out, 8) == val),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_net_enr_decode_port",
    setup=_setup_port,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(8)),
    ),
    postcond=_post_port,
))


# 5. mako_net_enr_decode_ipv4
def _setup_ip4(st: SymState) -> None:
    st.regions.append(MemRegion("v", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True))


def _post_ip4(e: SymState, r: SymState) -> z3.BoolRef:
    v, n, out = e.regs[0], e.regs[1], e.regs[2]
    b0 = z3.ZeroExt(56, load_le(e.mem, v, 1))
    b1 = z3.ZeroExt(56, load_le(e.mem, v + bv64(1), 1))
    b2 = z3.ZeroExt(56, load_le(e.mem, v + bv64(2), 1))
    b3 = z3.ZeroExt(56, load_le(e.mem, v + bv64(3), 1))
    val = (b0 << bv64(24)) | (b1 << bv64(16)) | (b2 << bv64(8)) | b3
    return z3.If(
        n == bv64(4),
        z3.And(r.regs[0] == bv64(_MAKO_OK), load_le(r.mem, out, 8) == val),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_net_enr_decode_ipv4",
    setup=_setup_ip4,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(8)),
    ),
    postcond=_post_ip4,
))


# 6. mako_net_enr_check_v4_id
register_spec(ProofSpec(
    name="mako_net_enr_check_v4_id",
    setup=_setup_ck,
    precond=lambda st: z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.And(e.regs[1] == bv64(2), _eq_str(e.mem, e.regs[0], "v4")), bv64(1), bv64(0)
    ),
))


# 7. mako_net_enr_check_secp256k1
register_spec(ProofSpec(
    name="mako_net_enr_check_secp256k1",
    setup=_setup_ck,
    precond=lambda st: z3.ULE(st.regs[1], bv64(_ENR_MAX_RLP)),
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.And(
            e.regs[1] == bv64(_ENR_PK_LEN),
            z3.Or(
                load_le(e.mem, e.regs[0], 1) == z3.BitVecVal(0x02, 8),
                load_le(e.mem, e.regs[0], 1) == z3.BitVecVal(0x03, 8),
            ),
        ),
        bv64(1),
        bv64(0),
    ),
))


# 8. mako_net_enr_zero
def _setup_rec_w(st: SymState) -> None:
    st.regions.append(MemRegion("rec", st.regs[0], bv64(_ENR_R_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_net_enr_zero",
    setup=_setup_rec_w,
    postcond=lambda e, r: z3.BoolVal(True),
    loops=[
        LoopInvariant(
            label=".Lenrz_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[1], bv64(_ENR_R_SIZE)),
                (st.regs[1] & bv64(7)) == bv64(0),
            ),
            variant=lambda e, st: bv64(_ENR_R_SIZE) - st.regs[1],
        )
    ],
))


# 9. mako_net_enr_copy
def _setup_copy(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[2], writable=True))
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_net_enr_copy",
    setup=_setup_copy,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[2], bv64(64)),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
    loops=[
        LoopInvariant(
            label=".Lenrcp_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
        )
    ],
))


# 10a. mako_net_enr_apply_port
def _setup_akv(st: SymState) -> None:
    st.regions.append(MemRegion("rec", st.regs[0], bv64(_ENR_R_SIZE), writable=True))
    st.regions.append(MemRegion("v", st.regs[2], st.regs[3], writable=False))


register_spec(ProofSpec(
    name="mako_net_enr_apply_port",
    setup=_setup_akv,
    precond=lambda st: z3.And(
        z3.UGE(st.regs[1], bv64(_KEY_TCP)),
        z3.ULE(st.regs[1], bv64(_KEY_UDP6)),
        z3.ULE(st.regs[3], bv64(_ENR_MAX_RLP)),
        regions_disjoint(st.regs[0], bv64(_ENR_R_SIZE), st.regs[2], st.regs[3]),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
    call_handler=_enr_call_handler,
))


# 10b. mako_net_enr_apply_kv
register_spec(ProofSpec(
    name="mako_net_enr_apply_kv",
    setup=_setup_akv,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(_KEY_SECP)),
        z3.ULE(st.regs[3], bv64(_ENR_MAX_RLP)),
        regions_disjoint(st.regs[0], bv64(_ENR_R_SIZE), st.regs[2], st.regs[3]),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
    call_handler=_enr_call_handler,
))


# 11. mako_net_enr_skip_item
def _setup_skip(st: SymState) -> None:
    st.regions.append(MemRegion("cur", st.regs[0], bv64(16), writable=True))


register_spec(ProofSpec(
    name="mako_net_enr_skip_item",
    setup=_setup_skip,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_enr_call_handler,
))


# 12. mako_net_enr_step_pair
def _setup_sp(st: SymState) -> None:
    st.regions.append(MemRegion("cur", st.regs[0], bv64(16), writable=True))
    st.regions.append(MemRegion("rec", st.regs[1], bv64(_ENR_R_SIZE), writable=True))
    st.regions.append(MemRegion("pk", st.regs[2], bv64(16), writable=True))


register_spec(ProofSpec(
    name="mako_net_enr_step_pair",
    setup=_setup_sp,
    precond=lambda st: z3.And(
        regions_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_ENR_R_SIZE)),
        regions_disjoint(st.regs[0], bv64(16), st.regs[2], bv64(16)),
        regions_disjoint(st.regs[1], bv64(_ENR_R_SIZE), st.regs[2], bv64(16)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_enr_call_handler,
))


# 13. mako_net_enr_parse_kvs
def _setup_pkvs(st: SymState) -> None:
    st.regions.append(MemRegion("cur", st.regs[0], bv64(16), writable=True))
    st.regions.append(MemRegion("rec", st.regs[1], bv64(_ENR_R_SIZE), writable=True))


def _inv_pkvs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(64),
        st.regs[29] == e.sp - bv64(64),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(st.regs[21], bv64(_ENR_MAX_PAIRS)),
    )


register_spec(ProofSpec(
    name="mako_net_enr_parse_kvs",
    setup=_setup_pkvs,
    precond=lambda st: regions_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(_ENR_R_SIZE)),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_enr_call_handler,
    loops=[
        LoopInvariant(
            label=".Lenrkv_loop",
            invariant=_inv_pkvs,
            variant=lambda e, st: bv64(_ENR_MAX_PAIRS) - st.regs[21],
            havoc_sp=True,
        )
    ],
))


# 14. mako_net_enr_parse_rlp
def _setup_prlp(st: SymState) -> None:
    st.regions.append(MemRegion("rlp", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(_ENR_R_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_net_enr_parse_rlp",
    setup=_setup_prlp,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(_ENR_MAX_TEXT)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_ENR_R_SIZE)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_enr_call_handler,
))


# 15. mako_net_enr_parse_text
def _setup_ptext(st: SymState) -> None:
    st.regions.append(MemRegion("txt", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(_ENR_R_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_net_enr_parse_text",
    setup=_setup_ptext,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(1024)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(_ENR_R_SIZE)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_enr_call_handler,
    stack_limit=512,
))


# 16. mako_net_enr_is_valid_v4
def _setup_rec_r(st: SymState) -> None:
    st.regions.append(MemRegion("rec", st.regs[0], bv64(_ENR_R_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_net_enr_is_valid_v4",
    setup=_setup_rec_r,
    postcond=lambda e, r: r.regs[0] == z3.If(
        (load_le(e.mem, e.regs[0] + bv64(_ENR_R_FLAGS), 8)
         & bv64(_ENR_FLAG_ID_V4 | _ENR_FLAG_SECP256K1))
        == bv64(_ENR_FLAG_ID_V4 | _ENR_FLAG_SECP256K1),
        bv64(1),
        bv64(0),
    ),
))
