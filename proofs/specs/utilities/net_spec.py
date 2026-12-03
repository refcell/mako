"""100% formal machine-code proofs for src/utilities/net/{tcp,udp}.S."""

import platform
from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_TCP_SIZE = 96
_TCP_STATE = 0
_TCP_HANDLE = 8
_TCP_VT = 16
_TCP_RX_RING = 24
_TCP_TX_RING = 56
_TCP_ERR = 88

_TCP_CLOSED = 0
_TCP_LISTENING = 1
_TCP_CONNECTING = 2
_TCP_ESTABLISHED = 3
_TCP_CLOSING = 4

_RING_SIZE = 32
_SOCKADDR_SIZE = 16
_AF_INET = 2
_UDP_HDR = 8
_UDP_MAX_PAY = 1280
_UDP_MAX_FRAME = 1288

_ERR_INVALID = -1
_ERR_BOUNDS = -4
_ERR_IO = -12
_IS_DARWIN = platform.system() == "Darwin"


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _bswap16(v16: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(z3.Extract(7, 0, v16), z3.Extract(15, 8, v16))


# --- 1. mako_tcp_conn_init ---


def _tcp_init_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ring_init":
        raise AssertionError(f"unexpected call target {target}")
    check_mem_access(st, st.regs[0], _RING_SIZE, True, obligations, f"ring_init_0x{st.pc:x}")
    clobber_caller_saved(st, f"rinit_{st.steps}")
    rc = z3.BitVec(f"rinit_rc_{st.steps}", 64)
    st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
    st.regs[0] = rc


register_spec(ProofSpec(
    name="mako_tcp_conn_init",
    setup=lambda st: st.regions.append(
        MemRegion("conn", st.regs[0], bv64(_TCP_SIZE), writable=True)
    ),
    call_handler=_tcp_init_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_TCP_STATE), 8) == bv64(_TCP_CLOSED),
            load_le(r.mem, e.regs[0] + bv64(_TCP_HANDLE), 8) == e.regs[2],
            load_le(r.mem, e.regs[0] + bv64(_TCP_VT), 8) == e.regs[1],
            load_le(r.mem, e.regs[0] + bv64(_TCP_ERR), 8) == bv64(0),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 2. mako_tcp_transition ---

_ALLOWED_TCP_EDGES = (
    (_TCP_CLOSED, _TCP_LISTENING),
    (_TCP_CLOSED, _TCP_CONNECTING),
    (_TCP_CLOSED, _TCP_ESTABLISHED),
    (_TCP_LISTENING, _TCP_CLOSED),
    (_TCP_LISTENING, _TCP_CLOSING),
    (_TCP_CONNECTING, _TCP_CLOSED),
    (_TCP_CONNECTING, _TCP_ESTABLISHED),
    (_TCP_CONNECTING, _TCP_CLOSING),
    (_TCP_ESTABLISHED, _TCP_CLOSED),
    (_TCP_ESTABLISHED, _TCP_CLOSING),
    (_TCP_CLOSING, _TCP_CLOSED),
)


def _post_tcp_transition(e: SymState, r: SymState) -> z3.BoolRef:
    c, nxt = e.regs[0], e.regs[1]
    cur = load_le(e.mem, c + bv64(_TCP_STATE), 8)
    valid = z3.Or(*[z3.And(cur == bv64(s0), nxt == bv64(s1)) for s0, s1 in _ALLOWED_TCP_EDGES])
    ok_case = z3.And(
        valid,
        r.regs[0] == bv64(0),
        load_le(r.mem, c + bv64(_TCP_STATE), 8) == nxt,
    )
    err_case = z3.And(
        z3.Not(valid),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, err_case)


register_spec(ProofSpec(
    name="mako_tcp_transition",
    setup=lambda st: st.regions.append(
        MemRegion("conn", st.regs[0], bv64(_TCP_SIZE), writable=True)
    ),
    postcond=_post_tcp_transition,
))


# --- 3. mako_tcp_ring_peek ---

_PEEK_BUF = z3.BitVec("peek_buf_0", 64)
_PEEK_CAP = z3.BitVec("peek_cap_0", 64)
_PEEK_HEAD = z3.BitVec("peek_head_0", 64)
_PEEK_TAIL = z3.BitVec("peek_tail_0", 64)
_K_PEEK = z3.BitVec("k_tcp_peek", 64)


def _setup_tcp_peek(st: SymState) -> None:
    hdr, dst, length = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("ring", hdr, bv64(_RING_SIZE), writable=False),
        MemRegion("buf", _PEEK_BUF, _PEEK_CAP, writable=False),
        MemRegion("dst", dst, length, writable=True),
    ])
    st.path_conds.extend([
        _PEEK_CAP != bv64(0),
        z3.ULE(_PEEK_CAP, bv64(1 << 30)),
        (_PEEK_CAP & (_PEEK_CAP - bv64(1))) == bv64(0),
        z3.ULE(_PEEK_TAIL - _PEEK_HEAD, _PEEK_CAP),
        _disjoint(hdr, bv64(_RING_SIZE), _PEEK_BUF, _PEEK_CAP),
        _disjoint(hdr, bv64(_RING_SIZE), dst, length),
        _disjoint(_PEEK_BUF, _PEEK_CAP, dst, length),
    ])


def _pre_tcp_peek(st: SymState) -> z3.BoolRef:
    hdr = st.regs[0]
    return z3.And(
        load_le(st.mem, hdr + bv64(0), 8) == _PEEK_BUF,
        load_le(st.mem, hdr + bv64(8), 8) == _PEEK_CAP,
        load_le(st.mem, hdr + bv64(16), 8) == _PEEK_HEAD,
        load_le(st.mem, hdr + bv64(24), 8) == _PEEK_TAIL,
    )


def _inv_tcp_peek(e: SymState, st: SymState) -> z3.BoolRef:
    hdr, dst, length = e.regs[0], e.regs[1], e.regs[2]
    used = _PEEK_TAIL - _PEEK_HEAD
    n_exp = z3.If(z3.ULT(length, used), length, used)
    idx = st.regs[10]
    k = _K_PEEK
    mask = _PEEK_CAP - bv64(1)
    b_k = load_le(e.mem, _PEEK_BUF + ((_PEEK_HEAD + k) & mask), 1)
    return z3.And(
        st.regs[0] == hdr,
        st.regs[1] == dst,
        st.regs[2] == length,
        st.regs[3] == _PEEK_BUF,
        st.regs[4] == _PEEK_CAP,
        st.regs[5] == _PEEK_HEAD,
        st.regs[6] == _PEEK_TAIL,
        st.regs[8] == n_exp,
        st.regs[9] == mask,
        z3.ULE(idx, n_exp),
        z3.Implies(
            z3.ULT(k, n_exp),
            load_le(st.mem, _PEEK_BUF + ((_PEEK_HEAD + k) & mask), 1) == b_k,
        ),
        z3.Implies(z3.ULT(k, idx), load_le(st.mem, dst + k, 1) == b_k),
    )


def _post_tcp_peek(e: SymState, r: SymState) -> z3.BoolRef:
    dst, length = e.regs[1], e.regs[2]
    used = _PEEK_TAIL - _PEEK_HEAD
    n_exp = z3.If(z3.ULT(length, used), length, used)
    k = _K_PEEK
    mask = _PEEK_CAP - bv64(1)
    return z3.And(
        r.regs[0] == n_exp,
        z3.Implies(
            z3.ULT(k, n_exp),
            load_le(r.mem, dst + k, 1) == load_le(e.mem, _PEEK_BUF + ((_PEEK_HEAD + k) & mask), 1),
        ),
    )


register_spec(ProofSpec(
    name="mako_tcp_ring_peek",
    setup=_setup_tcp_peek,
    precond=_pre_tcp_peek,
    loops=(
        LoopInvariant(
            label=".Ltcp_peek_loop",
            invariant=_inv_tcp_peek,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=_post_tcp_peek,
))


# --- 4. mako_tcp_poll_rx and mako_tcp_flush_tx ---


def _setup_tcp_io(st: SymState) -> None:
    c, scr, slen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("conn", c, bv64(_TCP_SIZE), writable=True),
        MemRegion("scratch", scr, slen, writable=True),
    ])
    st.path_conds.append(_disjoint(c, bv64(_TCP_SIZE), scr, slen))


def _tcp_io_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_ring_free":
        check_mem_access(st, st.regs[0], _RING_SIZE, False, obligations, f"rfree_0x{st.pc:x}")
        clobber_caller_saved(st, f"rfree_{st.steps}")
        st.regs[0] = z3.BitVec(f"rfree_ret_{st.steps}", 64)
        return
    if target == "mako_tcp_ring_peek":
        check_mem_access(st, st.regs[0], _RING_SIZE, False, obligations, f"rpeek_0x{st.pc:x}")
        max_len = st.regs[2]
        clobber_caller_saved(st, f"rpeek_{st.steps}")
        n = z3.BitVec(f"rpeek_n_{st.steps}", 64)
        st.path_conds.append(z3.ULE(n, max_len))
        st.regs[0] = n
        return
    if target == "mako_ring_push":
        check_mem_access(st, st.regs[0], _RING_SIZE, True, obligations, f"rpush_0x{st.pc:x}")
        n_arg = st.regs[2]
        clobber_caller_saved(st, f"rpush_{st.steps}")
        res = z3.BitVec(f"rpush_n_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, n_arg))
        st.regs[0] = res
        return
    if target in ("mako_io_net_recv", "mako_io_net_send"):
        want = st.regs[3]
        sreg = st.regions[1]
        obligations.append((
            f"tcp_io_buf_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[2] == sreg.base, z3.ULE(want, sreg.length))),
        ))
        clobber_caller_saved(st, f"nio_{st.steps}")
        st.regs[0] = z3.BitVec(f"nio_ret_{st.steps}", 64)
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_tcp_poll_rx(e: SymState, r: SymState) -> z3.BoolRef:
    c, slen = e.regs[0], e.regs[2]
    st0 = load_le(e.mem, c + bv64(_TCP_STATE), 8)
    wrong_st = z3.And(
        st0 != bv64(_TCP_ESTABLISHED),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    ok_or_io = z3.And(
        st0 == bv64(_TCP_ESTABLISHED),
        z3.Or(z3.ULE(r.regs[0], slen), r.regs[0] == bv64(_ERR_IO)),
    )
    return z3.Or(wrong_st, ok_or_io)


register_spec(ProofSpec(
    name="mako_tcp_poll_rx",
    setup=_setup_tcp_io,
    call_handler=_tcp_io_call_handler,
    postcond=_post_tcp_poll_rx,
))


def _post_tcp_flush_tx(e: SymState, r: SymState) -> z3.BoolRef:
    c, slen = e.regs[0], e.regs[2]
    st0 = load_le(e.mem, c + bv64(_TCP_STATE), 8)
    can_tx = z3.Or(st0 == bv64(_TCP_ESTABLISHED), st0 == bv64(_TCP_CLOSING))
    wrong_st = z3.And(
        z3.Not(can_tx),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    ok_or_io = z3.And(
        can_tx,
        z3.Or(z3.ULE(r.regs[0], slen), r.regs[0] == bv64(_ERR_IO)),
    )
    return z3.Or(wrong_st, ok_or_io)


register_spec(ProofSpec(
    name="mako_tcp_flush_tx",
    setup=_setup_tcp_io,
    call_handler=_tcp_io_call_handler,
    postcond=_post_tcp_flush_tx,
))


# --- 5. IPv4 sockaddr encode & parse (udp.S) ---


def _post_sockaddr_ipv4(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[0]
    ip_be = z3.Extract(31, 0, e.regs[1])
    port = z3.Extract(15, 0, e.regs[2])
    fam_chk = (
        z3.And(
            load_le(r.mem, out + bv64(0), 1) == z3.BitVecVal(_SOCKADDR_SIZE, 8),
            load_le(r.mem, out + bv64(1), 1) == z3.BitVecVal(_AF_INET, 8),
        )
        if _IS_DARWIN
        else load_le(r.mem, out + bv64(0), 2) == z3.BitVecVal(_AF_INET, 16)
    )
    return z3.And(
        r.regs[0] == bv64(_SOCKADDR_SIZE),
        fam_chk,
        load_le(r.mem, out + bv64(2), 2) == _bswap16(port),
        load_le(r.mem, out + bv64(4), 4) == ip_be,
        load_le(r.mem, out + bv64(8), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_net_sockaddr_ipv4",
    setup=lambda st: st.regions.append(
        MemRegion("sa", st.regs[0], bv64(_SOCKADDR_SIZE), writable=True)
    ),
    postcond=_post_sockaddr_ipv4,
))


def _setup_sockaddr_parse(st: SymState) -> None:
    sa, ip_out, port_out = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("sa", sa, bv64(_SOCKADDR_SIZE), writable=False),
        MemRegion("ip_out", ip_out, bv64(4), writable=True),
        MemRegion("port_out", port_out, bv64(2), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(sa, bv64(_SOCKADDR_SIZE), ip_out, bv64(4)),
        _disjoint(sa, bv64(_SOCKADDR_SIZE), port_out, bv64(2)),
        _disjoint(ip_out, bv64(4), port_out, bv64(2)),
    ])


def _post_sockaddr_parse(e: SymState, r: SymState) -> z3.BoolRef:
    sa, ip_out, port_out = e.regs[0], e.regs[1], e.regs[2]
    fam_ok = (
        z3.And(
            load_le(e.mem, sa + bv64(0), 1) == z3.BitVecVal(_SOCKADDR_SIZE, 8),
            load_le(e.mem, sa + bv64(1), 1) == z3.BitVecVal(_AF_INET, 8),
        )
        if _IS_DARWIN
        else load_le(e.mem, sa + bv64(0), 2) == z3.BitVecVal(_AF_INET, 16)
    )
    ok_case = z3.And(
        fam_ok,
        r.regs[0] == bv64(0),
        load_le(r.mem, ip_out, 4) == load_le(e.mem, sa + bv64(4), 4),
        load_le(r.mem, port_out, 2) == _bswap16(load_le(e.mem, sa + bv64(2), 2)),
    )
    err_case = z3.And(
        z3.Not(fam_ok),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, err_case)


register_spec(ProofSpec(
    name="mako_net_sockaddr_parse",
    setup=_setup_sockaddr_parse,
    postcond=_post_sockaddr_parse,
))


# --- 6. UDP frame encode & decode (udp.S) ---

_K_UDP = z3.BitVec("k_udp_enc", 64)


def _setup_udp_enc(st: SymState) -> None:
    dst, cap, pay, plen = st.regs[0], st.regs[1], st.regs[4], st.regs[5]
    st.regions.extend([
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("pay", pay, plen, writable=False),
    ])
    st.path_conds.append(_disjoint(dst, cap, pay, plen))


def _inv_udp_enc(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, ip, port, pay, plen = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    )
    idx = st.regs[7]
    k = _K_UDP
    return z3.And(
        z3.ULE(plen, bv64(_UDP_MAX_PAY)),
        z3.UGE(cap, plen + bv64(_UDP_HDR)),
        st.regs[0] == dst,
        st.regs[1] == cap,
        st.regs[4] == pay,
        st.regs[5] == plen,
        st.regs[6] == plen + bv64(_UDP_HDR),
        z3.ULE(idx, plen),
        load_le(st.mem, dst + bv64(0), 4) == z3.Extract(31, 0, ip),
        load_le(st.mem, dst + bv64(4), 2) == _bswap16(z3.Extract(15, 0, port)),
        load_le(st.mem, dst + bv64(6), 2) == _bswap16(z3.Extract(15, 0, plen)),
        z3.Implies(z3.ULT(k, plen), load_le(st.mem, pay + k, 1) == load_le(e.mem, pay + k, 1)),
        z3.Implies(
            z3.ULT(k, idx),
            load_le(st.mem, dst + bv64(_UDP_HDR) + k, 1) == load_le(e.mem, pay + k, 1),
        ),
    )


def _post_udp_enc(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, ip, port, pay, plen = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    )
    k = _K_UDP
    inv_case = z3.And(
        z3.UGT(plen, bv64(_UDP_MAX_PAY)),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    bnd_case = z3.And(
        z3.ULE(plen, bv64(_UDP_MAX_PAY)),
        z3.ULT(cap, plen + bv64(_UDP_HDR)),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.mem.eq_mem(e.mem),
    )
    ok_case = z3.And(
        z3.ULE(plen, bv64(_UDP_MAX_PAY)),
        z3.UGE(cap, plen + bv64(_UDP_HDR)),
        r.regs[0] == plen + bv64(_UDP_HDR),
        load_le(r.mem, dst + bv64(0), 4) == z3.Extract(31, 0, ip),
        load_le(r.mem, dst + bv64(4), 2) == _bswap16(z3.Extract(15, 0, port)),
        load_le(r.mem, dst + bv64(6), 2) == _bswap16(z3.Extract(15, 0, plen)),
        z3.Implies(
            z3.ULT(k, plen),
            load_le(r.mem, dst + bv64(_UDP_HDR) + k, 1) == load_le(e.mem, pay + k, 1),
        ),
    )
    return z3.Or(inv_case, bnd_case, ok_case)


register_spec(ProofSpec(
    name="mako_udp_frame_encode",
    setup=_setup_udp_enc,
    loops=(
        LoopInvariant(
            label=".Ludp_enc_loop",
            invariant=_inv_udp_enc,
            variant=lambda e, st: e.regs[5] - st.regs[7],
            havoc_regs=(6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
    postcond=_post_udp_enc,
))


def _setup_udp_dec(st: SymState) -> None:
    src, slen, ip_out, port_out, len_out = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("ip_out", ip_out, bv64(4), writable=True),
        MemRegion("port_out", port_out, bv64(2), writable=True),
        MemRegion("len_out", len_out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(src, slen, ip_out, bv64(4)),
        _disjoint(src, slen, port_out, bv64(2)),
        _disjoint(src, slen, len_out, bv64(8)),
        _disjoint(ip_out, bv64(4), port_out, bv64(2)),
        _disjoint(ip_out, bv64(4), len_out, bv64(8)),
        _disjoint(port_out, bv64(2), len_out, bv64(8)),
    ])


def _post_udp_dec(e: SymState, r: SymState) -> z3.BoolRef:
    src, slen, ip_out, port_out, len_out = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    )
    plen = z3.ZeroExt(48, _bswap16(load_le(e.mem, src + bv64(6), 2)))
    valid = z3.And(
        z3.UGE(slen, bv64(_UDP_HDR)),
        z3.ULE(plen, bv64(_UDP_MAX_PAY)),
        plen + bv64(_UDP_HDR) == slen,
    )
    ok_case = z3.And(
        valid,
        r.regs[0] == bv64(_UDP_HDR),
        load_le(r.mem, ip_out, 4) == load_le(e.mem, src + bv64(0), 4),
        load_le(r.mem, port_out, 2) == _bswap16(load_le(e.mem, src + bv64(4), 2)),
        load_le(r.mem, len_out, 8) == plen,
    )
    err_case = z3.And(
        z3.Not(valid),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, err_case)


register_spec(ProofSpec(
    name="mako_udp_frame_decode",
    setup=_setup_udp_dec,
    postcond=_post_udp_dec,
))


# --- 7. mako_udp_send and mako_udp_recv ---


def _udp_io_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target not in ("mako_io_net_send", "mako_io_net_recv"):
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"udp_io_len_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(z3.UGE(st.regs[3], bv64(_UDP_HDR)), z3.ULE(st.regs[3], bv64(_UDP_MAX_FRAME))),
        ),
    ))
    clobber_caller_saved(st, f"udpio_{st.steps}")
    st.regs[0] = z3.BitVec(f"udpio_ret_{st.steps}", 64)


register_spec(ProofSpec(
    name="mako_udp_send",
    setup=lambda st: st.regions.extend([
        MemRegion("vt", st.regs[0], bv64(64), writable=False),
        MemRegion("frame", st.regs[2], st.regs[3], writable=False),
    ]),
    call_handler=_udp_io_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(z3.ULT(e.regs[3], bv64(_UDP_HDR)), z3.UGT(e.regs[3], bv64(_UDP_MAX_FRAME))),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        z3.And(
            z3.UGE(e.regs[3], bv64(_UDP_HDR)),
            z3.ULE(e.regs[3], bv64(_UDP_MAX_FRAME)),
            z3.Or(z3.ULE(r.regs[0], e.regs[3]), r.regs[0] == bv64(_ERR_IO)),
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_udp_recv",
    setup=lambda st: st.regions.extend([
        MemRegion("vt", st.regs[0], bv64(64), writable=False),
        MemRegion("buf", st.regs[2], st.regs[3], writable=True),
    ]),
    call_handler=_udp_io_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULT(e.regs[3], bv64(_UDP_HDR)), r.regs[0] == bv64(_ERR_BOUNDS)),
        z3.And(
            z3.UGE(e.regs[3], bv64(_UDP_HDR)),
            z3.Or(
                z3.And(z3.ULE(r.regs[0], e.regs[3]), z3.ULE(r.regs[0], bv64(_UDP_MAX_FRAME))),
                r.regs[0] == bv64(_ERR_IO),
            ),
        ),
    ),
))
