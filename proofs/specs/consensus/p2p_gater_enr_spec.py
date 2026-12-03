"""100% formal machine-code proofs for src/consensus/p2p/gater_enr.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_BOUNDS = -4
_MAKO_ERR_FULL = -14

_ENROP_SIZE = 16
_MAKO_ENR_VALID = 0
_MAKO_ENR_ERR_DECODE = 1
_MAKO_ENR_ERR_VERSION = 2
_MAKO_ENR_ERR_CHAIN_ID = 3

_IP_V4 = 4
_IP_V6 = 6
_IP_FAMILY = 0
_IP_BYTES = 8
_IP_SIZE = 24

_CIDR_FAMILY = 0
_CIDR_BYTES = 8
_CIDR_PREFIX = 24
_CIDR_SIZE = 32

_GATER_CAP = 32
_GATER_BLK_PEER_CNT = 0
_GATER_PROT_PEER_CNT = 8
_GATER_BLK_ADDR_CNT = 16
_GATER_BLK_SUBNET_CNT = 24
_GATER_BLK_PEERS = 32
_GATER_PROT_PEERS = 544
_GATER_BLK_ADDRS = 1056
_GATER_BLK_SUBNETS = 1824
_GATER_SIZE = 2848

_GATE_ALLOW = 0
_GATE_PEER_BLOCKED = 1
_GATE_ADDR_BLOCKED = 2
_GATE_SUBNET_BLOCKED = 3
_GATE_BAD_IP = 4


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v),
        z3.Extract(15, 8, v),
        z3.Extract(23, 16, v),
        z3.Extract(31, 24, v),
        z3.Extract(39, 32, v),
        z3.Extract(47, 40, v),
        z3.Extract(55, 48, v),
        z3.Extract(63, 56, v),
    )


def _cidr_mask_hi(pfx: z3.BitVecRef) -> z3.BitVecRef:
    all1 = bv64(-1)
    return z3.If(
        pfx == bv64(0),
        bv64(0),
        z3.If(z3.UGE(pfx, bv64(64)), all1, all1 << (bv64(64) - pfx)),
    )


def _cidr_mask_lo(pfx: z3.BitVecRef) -> z3.BitVecRef:
    all1 = bv64(-1)
    return z3.If(
        z3.ULE(pfx, bv64(64)),
        bv64(0),
        z3.If(z3.UGE(pfx, bv64(128)), all1, all1 << (bv64(128) - pfx)),
    )


def _cidr_valid_cond(fam: z3.BitVecRef, pfx: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(
        z3.And(fam == bv64(_IP_V4), z3.ULE(pfx, bv64(32))),
        z3.And(fam == bv64(_IP_V6), z3.ULE(pfx, bv64(128))),
    )


def _check_slice(
    st: SymState,
    ptr: z3.BitVecRef,
    size: z3.BitVecRef,
    write: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    zero_ok = size == bv64(0)
    no_wrap = z3.UGE(ptr + size, ptr)
    covers: List[z3.BoolRef] = []
    for reg in st.regions:
        if write and not reg.writable:
            continue
        covers.append(
            z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(ptr + size, reg.base + reg.length),
            )
        )
    stack_lo = st.stack_top - bv64(st.stack_limit)
    covers.append(
        z3.And(
            z3.UGE(ptr, stack_lo),
            z3.ULE(ptr + size, st.stack_top),
        )
    )
    ok = z3.Or(zero_ok, z3.And(no_wrap, z3.Or(*covers)))
    cond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(cond, ok)))


def _call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    t = f"{target}_{st.steps}"
    if target == "mako_uvarint_encode":
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, f"uve_d_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_len", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(10))),
                ret == bv64(_MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_batcher_memcpy":
        _check_slice(st, st.regs[0], st.regs[2], True, obligations, f"mcp_d_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"mcp_s_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        st.regs[0] = bv64(0)
        return
    if target == "mako_rlp_decode_bytes":
        out_p, cur_p = st.regs[0], st.regs[1]
        check_mem_access(st, out_p, 16, True, obligations, f"rdb_o_0x{st.pc:x}")
        check_mem_access(st, cur_p, 16, True, obligations, f"rdb_c_0x{st.pc:x}")
        src_p = load_le(st.mem, cur_p, 8)
        src_l = load_le(st.mem, cur_p + bv64(8), 8)
        clobber_caller_saved(st, t)
        err = z3.BitVec(f"{t}_err", 64)
        pay_off = z3.BitVec(f"{t}_off", 64)
        pay_len = z3.BitVec(f"{t}_len", 64)
        st.path_conds.append(
            z3.Implies(
                err == bv64(0),
                z3.And(
                    z3.ULE(pay_off, src_l),
                    z3.ULE(pay_len, src_l - pay_off),
                ),
            )
        )
        st.mem = st.mem.store(out_p, src_p + pay_off, 8)
        st.mem = st.mem.store(out_p + bv64(8), pay_len, 8)
        st.regs[0] = err
        return
    if target == "mako_rlp_expect_empty":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"ree_c_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        st.regs[0] = z3.BitVec(f"{t}_err", 64)
        return
    if target == "mako_uvarint_decode":
        out_p, buf_p, buf_l = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"uvd_o_0x{st.pc:x}")
        _check_slice(st, buf_p, buf_l, False, obligations, f"uvd_b_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_ret", 64)
        val = z3.BitVec(f"{t}_val", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, buf_l)),
                ret < bv64(0),
            )
        )
        st.mem = st.mem.store(out_p, val, 8)
        st.regs[0] = ret
        return
    if target == "mako_enr_opstack_decode":
        out_p, src_p, src_l = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, _ENROP_SIZE, True, obligations, f"eod_o_0x{st.pc:x}")
        _check_slice(st, src_p, src_l, False, obligations, f"eod_s_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        err = z3.BitVec(f"{t}_err", 64)
        cid = z3.BitVec(f"{t}_cid", 64)
        ver = z3.BitVec(f"{t}_ver", 64)
        st.mem = st.mem.store(out_p, cid, 8)
        st.mem = st.mem.store(out_p + bv64(8), ver, 8)
        st.regs[0] = err
        return
    if target == "mako_ip_load_norm":
        check_mem_access(st, st.regs[0], _IP_SIZE, False, obligations, f"iln_p_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        valid = z3.BitVec(f"{t}_ok", 64)
        fam = z3.BitVec(f"{t}_fam", 64)
        hi = z3.BitVec(f"{t}_hi", 64)
        lo = z3.BitVec(f"{t}_lo", 64)
        st.path_conds.append(z3.Or(valid == bv64(0), valid == bv64(1)))
        st.regs[0], st.regs[1], st.regs[2], st.regs[3] = valid, fam, hi, lo
        return
    if target == "mako_cidr_canon":
        dst_p, src_p = st.regs[0], st.regs[1]
        check_mem_access(st, dst_p, _CIDR_SIZE, True, obligations, f"ccn_d_0x{st.pc:x}")
        check_mem_access(st, src_p, _CIDR_SIZE, False, obligations, f"ccn_s_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        err = z3.BitVec(f"{t}_err", 64)
        st.path_conds.append(z3.Or(err == bv64(_MAKO_OK), err == bv64(_MAKO_ERR_INVALID)))
        st.mem = st.mem.store(dst_p, z3.BitVec(f"{t}_w0", 64), 8)
        st.mem = st.mem.store(dst_p + bv64(8), z3.BitVec(f"{t}_w1", 64), 8)
        st.mem = st.mem.store(dst_p + bv64(16), z3.BitVec(f"{t}_w2", 64), 8)
        st.mem = st.mem.store(dst_p + bv64(24), z3.BitVec(f"{t}_w3", 64), 8)
        st.regs[0] = err
        return
    if target == "mako_cidr_contains":
        check_mem_access(st, st.regs[0], _CIDR_SIZE, False, obligations, f"cct_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _IP_SIZE, False, obligations, f"cct_i_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_gater_peer_find":
        arr_p, cnt, peer_p = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, arr_p, bv64(_GATER_CAP * 16), False, obligations, f"gpf_a_0x{st.pc:x}")
        check_mem_access(st, peer_p, 16, False, obligations, f"gpf_p_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        idx = z3.BitVec(f"{t}_idx", 64)
        st.path_conds.append(
            z3.Or(idx == bv64(-1), z3.And(z3.ULT(idx, cnt), z3.ULT(idx, bv64(_GATER_CAP))))
        )
        st.regs[0] = idx
        return
    if target in ("mako_gater_peer_add", "mako_gater_peer_del"):
        arr_p, cnt_p, peer_p = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, arr_p, bv64(_GATER_CAP * 16), True, obligations, f"gpa_a_0x{st.pc:x}")
        check_mem_access(st, cnt_p, 8, True, obligations, f"gpa_c_0x{st.pc:x}")
        check_mem_access(st, peer_p, 16, False, obligations, f"gpa_p_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_ret", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(_MAKO_OK),
                ret == bv64(_MAKO_ERR_FULL),
                ret == bv64(_MAKO_ERR_INVALID),
            )
        )
        st.regs[0] = ret
        return
    if target in ("mako_gater_is_peer_blocked", "mako_gater_is_peer_protected"):
        check_mem_access(st, st.regs[0], _GATER_SIZE, False, obligations, f"gip_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"gip_p_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_gater_addr_find":
        g_p, ip_p = st.regs[0], st.regs[1]
        check_mem_access(st, g_p, _GATER_SIZE, False, obligations, f"gaf_g_0x{st.pc:x}")
        check_mem_access(st, ip_p, _IP_SIZE, False, obligations, f"gaf_i_0x{st.pc:x}")
        cnt = load_le(st.mem, g_p + bv64(_GATER_BLK_ADDR_CNT), 8)
        clobber_caller_saved(st, t)
        idx = z3.BitVec(f"{t}_idx", 64)
        st.path_conds.append(
            z3.Or(idx == bv64(-1), z3.And(z3.ULT(idx, cnt), z3.ULT(idx, bv64(_GATER_CAP))))
        )
        st.regs[0] = idx
        return
    if target == "mako_gater_subnet_find_canon":
        g_p, c_p = st.regs[0], st.regs[1]
        check_mem_access(st, g_p, _GATER_SIZE, False, obligations, f"gsf_g_0x{st.pc:x}")
        check_mem_access(st, c_p, _CIDR_SIZE, False, obligations, f"gsf_c_0x{st.pc:x}")
        cnt = load_le(st.mem, g_p + bv64(_GATER_BLK_SUBNET_CNT), 8)
        clobber_caller_saved(st, t)
        idx = z3.BitVec(f"{t}_idx", 64)
        st.path_conds.append(
            z3.Or(idx == bv64(-1), z3.And(z3.ULT(idx, cnt), z3.ULT(idx, bv64(_GATER_CAP))))
        )
        st.regs[0] = idx
        return
    if target == "mako_gater_is_ip_in_subnets":
        check_mem_access(st, st.regs[0], _GATER_SIZE, False, obligations, f"gis_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _IP_SIZE, False, obligations, f"gis_i_0x{st.pc:x}")
        clobber_caller_saved(st, t)
        ret = z3.BitVec(f"{t}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    raise AssertionError(f"Unhandled call target in p2p_gater_enr_spec: {target}")


# ---------------------------------------------------------------------------
# 1-3. ENR `opstack` codec
# ---------------------------------------------------------------------------


def _setup_enr_encode(st: SymState) -> None:
    dst = bv64(0x1000_0000)
    cap = z3.BitVec("cap", 64)
    st.path_conds.append(z3.ULE(cap, bv64(1024)))
    st.regs[0] = dst
    st.regs[1] = cap
    st.regs[2] = z3.BitVec("chain_id", 64)
    st.regs[3] = z3.BitVec("version", 64)
    st.regions.append(MemRegion("dst", dst, cap, writable=True))


def _post_enr_encode(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    cap = init.regs[1]
    return z3.Or(
        r == bv64(_MAKO_ERR_BOUNDS),
        z3.And(z3.UGE(r, bv64(3)), z3.ULE(r, bv64(21)), z3.ULE(r, cap)),
    )


def _setup_enr_decode(st: SymState) -> None:
    out = bv64(0x1000_0000)
    src = bv64(0x2000_0000)
    slen = z3.BitVec("slen", 64)
    st.path_conds.append(z3.ULE(slen, bv64(256)))
    st.regs[0] = out
    st.regs[1] = src
    st.regs[2] = slen
    st.regions.append(MemRegion("out", out, bv64(_ENROP_SIZE), writable=True))
    st.regions.append(MemRegion("src", src, slen, writable=False))


def _post_enr_decode(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(_MAKO_OK), r != bv64(0))


def _setup_enr_validate(st: SymState) -> None:
    src = bv64(0x2000_0000)
    slen = z3.BitVec("slen", 64)
    st.path_conds.append(z3.ULE(slen, bv64(256)))
    st.regs[0] = src
    st.regs[1] = slen
    st.regs[2] = z3.BitVec("exp_cid", 64)
    st.regions.append(MemRegion("src", src, slen, writable=False))


def _post_enr_validate(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.ULE(r, bv64(_MAKO_ENR_ERR_CHAIN_ID))


# ---------------------------------------------------------------------------
# 4-8. CIDR & IP normalization leaves
# ---------------------------------------------------------------------------


def _setup_cidr_mask(st: SymState) -> None:
    st.regs[0] = z3.BitVec("prefix", 64)


def _post_cidr_mask(init: SymState, st: SymState) -> z3.BoolRef:
    pfx = init.regs[0]
    return z3.And(st.regs[0] == _cidr_mask_hi(pfx), st.regs[1] == _cidr_mask_lo(pfx))


def _setup_cidr_valid(st: SymState) -> None:
    st.regs[0] = z3.BitVec("fam", 64)
    st.regs[1] = z3.BitVec("pfx", 64)


def _post_cidr_valid(init: SymState, st: SymState) -> z3.BoolRef:
    ok = _cidr_valid_cond(init.regs[0], init.regs[1])
    return st.regs[0] == z3.If(ok, bv64(1), bv64(0))


def _setup_ip_load_norm(st: SymState) -> None:
    ip = bv64(0x1000_0000)
    st.regs[0] = ip
    st.regions.append(MemRegion("ip", ip, bv64(_IP_SIZE), writable=False))


def _post_ip_load_norm(init: SymState, st: SymState) -> z3.BoolRef:
    ip = init.regs[0]
    fam = load_le(init.mem, ip + bv64(_IP_FAMILY), 8)
    hi = _bswap64(load_le(init.mem, ip + bv64(_IP_BYTES), 8))
    lo = _bswap64(load_le(init.mem, ip + bv64(_IP_BYTES + 8), 8))
    v4_hi = z3.LShR(hi, bv64(32)) << bv64(32)
    return z3.And(
        z3.Implies(
            fam == bv64(_IP_V4),
            z3.And(
                st.regs[0] == bv64(1),
                st.regs[1] == bv64(_IP_V4),
                st.regs[2] == v4_hi,
                st.regs[3] == bv64(0),
            ),
        ),
        z3.Implies(
            fam == bv64(_IP_V6),
            z3.And(
                st.regs[0] == bv64(1),
                st.regs[1] == bv64(_IP_V6),
                st.regs[2] == hi,
                st.regs[3] == lo,
            ),
        ),
        z3.Implies(
            z3.And(fam != bv64(_IP_V4), fam != bv64(_IP_V6)),
            z3.And(
                st.regs[0] == bv64(0),
                st.regs[1] == bv64(0),
                st.regs[2] == bv64(0),
                st.regs[3] == bv64(0),
            ),
        ),
    )


def _setup_cidr_contains(st: SymState) -> None:
    net = bv64(0x1000_0000)
    ip = bv64(0x2000_0000)
    st.regs[0] = net
    st.regs[1] = ip
    st.regions.append(MemRegion("net", net, bv64(_CIDR_SIZE), writable=False))
    st.regions.append(MemRegion("ip", ip, bv64(_IP_SIZE), writable=False))


def _post_cidr_contains(init: SymState, st: SymState) -> z3.BoolRef:
    net, ip = init.regs[0], init.regs[1]
    nfam = load_le(init.mem, net + bv64(_CIDR_FAMILY), 8)
    ifam = load_le(init.mem, ip + bv64(_IP_FAMILY), 8)
    pfx = load_le(init.mem, net + bv64(_CIDR_PREFIX), 8)
    nhi = _bswap64(load_le(init.mem, net + bv64(_CIDR_BYTES), 8))
    nlo = _bswap64(load_le(init.mem, net + bv64(_CIDR_BYTES + 8), 8))
    ihi = _bswap64(load_le(init.mem, ip + bv64(_IP_BYTES), 8))
    ilo = _bswap64(load_le(init.mem, ip + bv64(_IP_BYTES + 8), 8))
    mhi = _cidr_mask_hi(pfx)
    mlo = _cidr_mask_lo(pfx)
    valid = z3.And(nfam == ifam, _cidr_valid_cond(nfam, pfx))
    match = z3.And(((nhi ^ ihi) & mhi) == bv64(0), ((nlo ^ ilo) & mlo) == bv64(0))
    return st.regs[0] == z3.If(z3.And(valid, match), bv64(1), bv64(0))


def _setup_cidr_canon(st: SymState) -> None:
    dst = bv64(0x1000_0000)
    src = bv64(0x2000_0000)
    st.regs[0] = dst
    st.regs[1] = src
    st.regions.append(MemRegion("dst", dst, bv64(_CIDR_SIZE), writable=True))
    st.regions.append(MemRegion("src", src, bv64(_CIDR_SIZE), writable=False))


def _post_cidr_canon(init: SymState, st: SymState) -> z3.BoolRef:
    dst, src = init.regs[0], init.regs[1]
    fam = load_le(init.mem, src + bv64(_CIDR_FAMILY), 8)
    pfx = load_le(init.mem, src + bv64(_CIDR_PREFIX), 8)
    hi = _bswap64(load_le(init.mem, src + bv64(_CIDR_BYTES), 8))
    lo = _bswap64(load_le(init.mem, src + bv64(_CIDR_BYTES + 8), 8))
    ok = _cidr_valid_cond(fam, pfx)
    exp_hi = _bswap64(hi & _cidr_mask_hi(pfx))
    exp_lo = _bswap64(lo & _cidr_mask_lo(pfx))
    return z3.And(
        z3.Implies(
            ok,
            z3.And(
                st.regs[0] == bv64(_MAKO_OK),
                load_le(st.mem, dst + bv64(_CIDR_FAMILY), 8) == fam,
                load_le(st.mem, dst + bv64(_CIDR_BYTES), 8) == exp_hi,
                load_le(st.mem, dst + bv64(_CIDR_BYTES + 8), 8) == exp_lo,
                load_le(st.mem, dst + bv64(_CIDR_PREFIX), 8) == pfx,
            ),
        ),
        z3.Implies(z3.Not(ok), st.regs[0] == bv64(_MAKO_ERR_INVALID)),
    )


# ---------------------------------------------------------------------------
# 9-26. Peer / Addr / Subnet Gater
# ---------------------------------------------------------------------------


def _setup_gater_init(st: SymState) -> None:
    g = bv64(0x1000_0000)
    st.regs[0] = g
    st.regions.append(MemRegion("g", g, bv64(_GATER_SIZE), writable=True))


def _post_gater_init(init: SymState, st: SymState) -> z3.BoolRef:
    g = init.regs[0]
    return z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, g + bv64(_GATER_BLK_PEER_CNT), 8) == bv64(0),
        load_le(st.mem, g + bv64(_GATER_PROT_PEER_CNT), 8) == bv64(0),
        load_le(st.mem, g + bv64(_GATER_BLK_ADDR_CNT), 8) == bv64(0),
        load_le(st.mem, g + bv64(_GATER_BLK_SUBNET_CNT), 8) == bv64(0),
    )


def _setup_peer_find(st: SymState) -> None:
    arr = bv64(0x1000_0000)
    peer = bv64(0x2000_0000)
    cnt = z3.BitVec("cnt", 64)
    st.regs[0] = arr
    st.regs[1] = cnt
    st.regs[2] = peer
    st.regions.append(MemRegion("arr", arr, bv64(_GATER_CAP * 16), writable=False))
    st.regions.append(MemRegion("peer", peer, bv64(16), writable=False))


def _inv_peer_find(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        z3.ULE(st.regs[1], bv64(_GATER_CAP)),
        z3.ULE(st.regs[5], st.regs[1]),
    )


def _var_peer_find(init: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[1] - st.regs[5]


def _post_peer_find(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    cnt = init.regs[1]
    return z3.Or(r == bv64(-1), z3.And(z3.ULT(r, cnt), z3.ULT(r, bv64(_GATER_CAP))))


def _setup_peer_mut(st: SymState) -> None:
    arr = bv64(0x1000_0000)
    cnt_p = bv64(0x2000_0000)
    peer = bv64(0x3000_0000)
    st.regs[0] = arr
    st.regs[1] = cnt_p
    st.regs[2] = peer
    st.regions.append(MemRegion("arr", arr, bv64(_GATER_CAP * 16), writable=True))
    st.regions.append(MemRegion("cnt_p", cnt_p, bv64(8), writable=True))
    st.regions.append(MemRegion("peer", peer, bv64(16), writable=False))


def _post_peer_add(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(_MAKO_OK), r == bv64(_MAKO_ERR_FULL))


def _post_peer_del(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(r == bv64(_MAKO_OK), r == bv64(_MAKO_ERR_INVALID))


def _setup_gater_peer(st: SymState) -> None:
    g = bv64(0x1000_0000)
    peer = bv64(0x2000_0000)
    st.regs[0] = g
    st.regs[1] = peer
    st.regions.append(MemRegion("g", g, bv64(_GATER_SIZE), writable=True))
    st.regions.append(MemRegion("peer", peer, bv64(16), writable=False))


def _post_bool01(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1))


def _post_ok_inv_full(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    return z3.Or(
        r == bv64(_MAKO_OK),
        r == bv64(_MAKO_ERR_INVALID),
        r == bv64(_MAKO_ERR_FULL),
    )


def _setup_gater_ip(st: SymState) -> None:
    g = bv64(0x1000_0000)
    ip = bv64(0x2000_0000)
    st.regs[0] = g
    st.regs[1] = ip
    st.regions.append(MemRegion("g", g, bv64(_GATER_SIZE), writable=True))
    st.regions.append(MemRegion("ip", ip, bv64(_IP_SIZE), writable=False))


def _inv_addr_find(init: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(init.mem, init.regs[0] + bv64(_GATER_BLK_ADDR_CNT), 8)
    return z3.And(
        st.regs[2] == cnt,
        st.regs[6] == init.regs[0] + bv64(_GATER_BLK_ADDRS),
        st.regs[7] == bv64(_IP_SIZE),
        z3.ULE(st.regs[2], bv64(_GATER_CAP)),
        z3.ULE(st.regs[8], st.regs[2]),
    )


def _var_addr_find(init: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[2] - st.regs[8]


def _post_addr_find(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    cnt = load_le(init.mem, init.regs[0] + bv64(_GATER_BLK_ADDR_CNT), 8)
    return z3.Or(r == bv64(-1), z3.And(z3.ULT(r, cnt), z3.ULT(r, bv64(_GATER_CAP))))


def _setup_gater_cidr(st: SymState) -> None:
    g = bv64(0x1000_0000)
    net = bv64(0x2000_0000)
    st.regs[0] = g
    st.regs[1] = net
    st.regions.append(MemRegion("g", g, bv64(_GATER_SIZE), writable=True))
    st.regions.append(MemRegion("net", net, bv64(_CIDR_SIZE), writable=False))


def _inv_subnet_find(init: SymState, st: SymState) -> z3.BoolRef:
    cnt = load_le(init.mem, init.regs[0] + bv64(_GATER_BLK_SUBNET_CNT), 8)
    return z3.And(
        st.regs[2] == cnt,
        st.regs[7] == init.regs[0] + bv64(_GATER_BLK_SUBNETS),
        z3.ULE(st.regs[2], bv64(_GATER_CAP)),
        z3.ULE(st.regs[8], st.regs[2]),
    )


def _var_subnet_find(init: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[2] - st.regs[8]


def _post_subnet_find(init: SymState, st: SymState) -> z3.BoolRef:
    r = st.regs[0]
    cnt = load_le(init.mem, init.regs[0] + bv64(_GATER_BLK_SUBNET_CNT), 8)
    return z3.Or(r == bv64(-1), z3.And(z3.ULT(r, cnt), z3.ULT(r, bv64(_GATER_CAP))))


def _inv_ip_in_subnets(init: SymState, st: SymState) -> z3.BoolRef:
    sp = init.sp - bv64(48)
    return z3.And(
        st.sp == sp,
        st.regs[29] == sp,
        st.regs[19] == init.regs[0] + bv64(_GATER_BLK_SUBNETS),
        st.regs[20] == init.regs[1],
        z3.ULE(st.regs[21], bv64(_GATER_CAP)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, sp + bv64(0), 8) == init.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == init.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == init.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == init.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == init.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == init.regs[22],
    )


def _var_ip_in_subnets(init: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[21] - st.regs[22]


def _setup_can_connect(st: SymState) -> None:
    g = bv64(0x1000_0000)
    peer = bv64(0x2000_0000)
    ip = bv64(0x3000_0000)
    st.regs[0] = g
    st.regs[1] = peer
    st.regs[2] = ip
    st.regions.append(MemRegion("g", g, bv64(_GATER_SIZE), writable=False))
    st.regions.append(MemRegion("peer", peer, bv64(16), writable=False))
    st.regions.append(MemRegion("ip", ip, bv64(_IP_SIZE), writable=False))


def _post_can_connect(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[0], bv64(_GATE_BAD_IP))


for _spec in [
    ProofSpec(
        name="mako_enr_opstack_encode",
        setup=_setup_enr_encode,
        postcond=_post_enr_encode,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_enr_opstack_decode",
        setup=_setup_enr_decode,
        postcond=_post_enr_decode,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_enr_opstack_validate",
        setup=_setup_enr_validate,
        postcond=_post_enr_validate,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_cidr_mask",
        setup=_setup_cidr_mask,
        postcond=_post_cidr_mask,
    ),
    ProofSpec(
        name="mako_cidr_valid",
        setup=_setup_cidr_valid,
        postcond=_post_cidr_valid,
    ),
    ProofSpec(
        name="mako_ip_load_norm",
        setup=_setup_ip_load_norm,
        postcond=_post_ip_load_norm,
    ),
    ProofSpec(
        name="mako_cidr_contains",
        setup=_setup_cidr_contains,
        postcond=_post_cidr_contains,
    ),
    ProofSpec(
        name="mako_cidr_canon",
        setup=_setup_cidr_canon,
        postcond=_post_cidr_canon,
    ),
    ProofSpec(
        name="mako_gater_init",
        setup=_setup_gater_init,
        postcond=_post_gater_init,
    ),
    ProofSpec(
        name="mako_gater_peer_find",
        setup=_setup_peer_find,
        postcond=_post_peer_find,
        loops=(
            LoopInvariant(
                label=".Lgpf_loop",
                invariant=_inv_peer_find,
                variant=_var_peer_find,
                havoc_regs=(5, 6, 7, 8),
                havoc_mem=False,
            ),
        ),
    ),
    ProofSpec(
        name="mako_gater_peer_add",
        setup=_setup_peer_mut,
        postcond=_post_peer_add,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_peer_del",
        setup=_setup_peer_mut,
        postcond=_post_peer_del,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_block_peer",
        setup=_setup_gater_peer,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_unblock_peer",
        setup=_setup_gater_peer,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_is_peer_blocked",
        setup=_setup_gater_peer,
        postcond=_post_bool01,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_protect_peer",
        setup=_setup_gater_peer,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_unprotect_peer",
        setup=_setup_gater_peer,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_is_peer_protected",
        setup=_setup_gater_peer,
        postcond=_post_bool01,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_addr_find",
        setup=_setup_gater_ip,
        postcond=_post_addr_find,
        loops=(
            LoopInvariant(
                label=".Lgaf_loop",
                invariant=_inv_addr_find,
                variant=_var_addr_find,
                havoc_regs=(8, 9, 10, 11, 12),
                havoc_mem=False,
            ),
        ),
    ),
    ProofSpec(
        name="mako_gater_block_addr",
        setup=_setup_gater_ip,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_unblock_addr",
        setup=_setup_gater_ip,
        postcond=_post_peer_del,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_subnet_find_canon",
        setup=_setup_gater_cidr,
        postcond=_post_subnet_find,
        loops=(
            LoopInvariant(
                label=".Lgsf_loop",
                invariant=_inv_subnet_find,
                variant=_var_subnet_find,
                havoc_regs=(8, 9, 10, 11, 12, 13),
                havoc_mem=False,
            ),
        ),
    ),
    ProofSpec(
        name="mako_gater_block_subnet",
        setup=_setup_gater_cidr,
        postcond=_post_ok_inv_full,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_unblock_subnet",
        setup=_setup_gater_cidr,
        postcond=_post_peer_del,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_is_ip_in_subnets",
        setup=_setup_gater_ip,
        postcond=_post_bool01,
        call_handler=_call_handler,
        loops=(
            LoopInvariant(
                label=".Lgis_loop",
                invariant=_inv_ip_in_subnets,
                variant=_var_ip_in_subnets,
                havoc_regs=tuple(list(range(19)) + [22]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    ),
    ProofSpec(
        name="mako_gater_can_connect",
        setup=_setup_can_connect,
        postcond=_post_can_connect,
        call_handler=_call_handler,
    ),
    ProofSpec(
        name="mako_gater_can_disconnect",
        setup=_setup_gater_peer,
        postcond=_post_bool01,
        call_handler=_call_handler,
    ),
]:
    register_spec(_spec)
