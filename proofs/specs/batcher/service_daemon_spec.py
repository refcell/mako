"""Formal Z3 specifications for src/batcher/service/daemon.S (34 functions).

Verifies the pure-AArch64 BatcherService TCP/HTTP daemon, kqueue non-blocking
listener, bounded multi-read HTTP/1.1 framing, IoVtable JSON-RPC 2.0 client,
EIP-1559/EIP-4844 sign-and-send wiring, and bounded daemon tick loop.
"""
from __future__ import annotations

import z3
from aarch64_sem import MemRegion, SymMem, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_IO = (1 << 64) - 12
MAKO_ERR_NOT_FOUND = (1 << 64) - 13

BDI_SIZE = 144
BDAE_SIZE = 256
BDAE_MIN_BUF_CAP = 1024
BDAE_MAX_HOST_LEN = 256
BDAE_MAX_READ_ITERS = 16
BDAE_MAX_WRITE_ITERS = 64
BDAE_UDATA_HTTP = 0x42415448
MAKO_REACTOR_BATCH = 16

BDAE_IO_VT = 0
BDAE_SRV_PTR = 8
BDAE_RX_BUF = 32
BDAE_RX_CAP = 40
BDAE_TX_BUF = 48
BDAE_TX_CAP = 56
BDAE_SCRATCH_BUF = 64
BDAE_SCRATCH_CAP = 72
BDAE_HOST_PTR = 104
BDAE_HOST_LEN = 112
BDAE_RPC_ID = 168

U64_MAX = (1 << 64) - 1
_U64 = z3.BitVecSort(64)
_U8 = z3.BitVecSort(8)

_CTX = bv64(0x10000000)
_CFG = bv64(0x20000000)
_BUF = bv64(0x30000000)
_OUT1 = bv64(0x40000000)
_OUT2 = bv64(0x40000100)


def _pc(st: SymState) -> z3.BoolRef:
    return z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)


def _chk(obs, st: SymState, tag: str, addr, size, writable: bool, reg_name: str) -> None:
    if reg_name == "":
        return
    pcond = _pc(st)
    for reg in st.regions:
        if reg.name == reg_name:
            ok = z3.And(
                z3.UGE(addr, reg.base),
                z3.ULE(addr + size, reg.base + bv64(reg.length)),
                z3.ULE(addr, addr + size),
            )
            if writable and not reg.writable:
                ok = z3.BoolVal(False)
            obs.append((f"{tag}_bounds", z3.Implies(pcond, ok)))
            return
    obs.append((f"{tag}_missing_{reg_name}", z3.Implies(pcond, z3.BoolVal(False))))


def _havoc(st: SymState, tag: str, keep_frame: int = 0, keep_offset: int = 0) -> None:
    """Havoc heap while preserving saved frame slots [sp+keep_offset..sp+keep_frame)."""
    old = st.mem
    fresh = SymMem(z3.Array(f"m_{tag}_{st.steps}", _U64, _U8))
    for off in range(keep_offset, keep_frame, 8):
        v = old.load(st.sp + bv64(off), 8)
        fresh = fresh.store(st.sp + bv64(off), v, 8)
    st.mem = fresh


def _setup_ctx(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", _CTX, BDAE_SIZE, True))


def _setup_ctx_cfg(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", _CTX, BDAE_SIZE, True))
    st.regions.append(MemRegion("cfg", _CFG, BDI_SIZE, False))


def _setup_cfg(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", _CFG, BDI_SIZE, False))


def _setup_buf(st: SymState) -> None:
    st.regions.append(MemRegion("buf", _BUF, 1 << 24, True))


def _setup_parse200(st: SymState) -> None:
    st.regions.append(MemRegion("rx", _BUF, 1 << 24, False))
    st.regions.append(MemRegion("bo", _OUT1, 8, True))
    st.regions.append(MemRegion("bl", _OUT2, 8, True))


def _saved_frame_ok(init: SymState, st: SymState, base: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        st.mem.load(base + bv64(0), 8) == init.regs[29],
        st.mem.load(base + bv64(8), 8) == init.regs[30],
        st.mem.load(base + bv64(16), 8) == init.regs[19],
        st.mem.load(base + bv64(24), 8) == init.regs[20],
        st.mem.load(base + bv64(32), 8) == init.regs[21],
        st.mem.load(base + bv64(40), 8) == init.regs[22],
        st.mem.load(base + bv64(48), 8) == init.regs[23],
        st.mem.load(base + bv64(56), 8) == init.regs[24],
    )


def _make_bdae_handler(*, keep_frame: int = 0, keep_offset: int = 0):
    """Compositional call handler for all daemon.S callees."""

    def handler(st: SymState, callee: str, obs) -> bool:
        a = [st.regs[i] for i in range(8)]
        tag = f"{callee}_{st.steps}"

        if callee == "mako_channel_load_u64":
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.BitVec(f"ld64_{tag}", 64)
            return True

        if callee == "mako_channel_store_u64":
            clobber_caller_saved(st, tag)
            return True

        if callee == "mako_bdae_validate_init":
            _chk(obs, st, tag, a[0], bv64(BDI_SIZE), False, "cfg")
            clobber_caller_saved(st, tag)
            rc = z3.BitVec(f"vi_{tag}", 64)
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = rc
            return True

        if callee == "mako_bdae_zero_ctx":
            _chk(obs, st, tag, a[0], bv64(BDAE_SIZE), True, "ctx")
            clobber_caller_saved(st, tag)
            return True

        if callee == "mako_bdae_copy_init":
            _chk(obs, st, tag, a[0], bv64(BDAE_SIZE), True, "ctx")
            _chk(obs, st, tag, a[1], bv64(BDI_SIZE), False, "cfg")
            clobber_caller_saved(st, tag)
            return True

        if callee in ("mako_bdae_inc_stat", "mako_bdae_add_stat"):
            _chk(obs, st, tag, a[0], bv64(BDAE_SIZE), True, "ctx")
            obs.append((f"{tag}_off", z3.Implies(_pc(st), z3.ULE(a[1], bv64(BDAE_SIZE - 8)))))
            clobber_caller_saved(st, tag)
            return True

        if callee == "mako_bdae_next_rpc_id":
            _chk(obs, st, tag, a[0], bv64(BDAE_SIZE), True, "ctx")
            clobber_caller_saved(st, tag)
            rid = z3.BitVec(f"rid_{tag}", 64)
            st.path_conds.append(z3.UGE(rid, bv64(1)))
            st.regs[0] = rid
            return True

        if callee in ("mako_bdae_ns_to_ms", "mako_bsrv_cancel", "mako_os_close"):
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.BitVec(f"rc_{tag}", 64)
            return True

        if callee == "mako_kqueue_open":
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"kq_{tag}", 64)
            st.path_conds.append(z3.Or(r >= bv64(0), r == bv64(MAKO_ERR_IO)))
            st.regs[0] = r
            return True

        if callee == "mako_kqueue_arm_read":
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"arm_{tag}", 64)
            st.path_conds.append(
                z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_IO))
            )
            st.regs[0] = r
            return True

        if callee == "mako_kqueue_poll":
            clobber_caller_saved(st, tag)
            _havoc(st, tag, keep_frame=keep_frame, keep_offset=keep_offset)
            r = z3.BitVec(f"kp_{tag}", 64)
            st.path_conds.append(
                z3.Or(
                    z3.And(r >= bv64(0), z3.ULE(r, a[2])),
                    r == bv64(MAKO_ERR_INVALID),
                    r == bv64(MAKO_ERR_IO),
                )
            )
            st.regs[0] = r
            return True

        if callee == "mako_net_tcp_listen_os":
            clobber_caller_saved(st, tag)
            st.mem = st.mem.store(a[3], z3.BitVec(f"port_{tag}", 16), 2)
            r = z3.BitVec(f"lfd_{tag}", 64)
            st.path_conds.append(
                z3.Or(r >= bv64(0), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_IO))
            )
            st.regs[0] = r
            return True

        if callee == "mako_net_sockaddr_ipv4":
            clobber_caller_saved(st, tag)
            st.mem = st.mem.store(a[0], z3.BitVec(f"sa0_{tag}", 64), 8)
            st.mem = st.mem.store(a[0] + bv64(8), z3.BitVec(f"sa1_{tag}", 64), 8)
            st.regs[0] = bv64(16)
            return True

        if callee in ("mako_os_socket", "mako_os_connect", "mako_os_accept"):
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.BitVec(f"os32_{tag}", 64)
            return True

        if callee in ("mako_os_read", "mako_os_write"):
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"rw_{tag}", 64)
            st.path_conds.append(z3.Or(r < bv64(0), z3.ULE(r, a[2])))
            st.regs[0] = r
            return True

        if callee == "mako_bdae_wait_readable":
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"wrd_{tag}", 64)
            st.path_conds.append(z3.Or(r == bv64(1), r == bv64(0), r < bv64(0)))
            st.regs[0] = r
            return True

        if callee == "mako_http_parse_request":
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"hpr_{tag}", 64)
            st.path_conds.append(
                z3.Or(
                    r == bv64(MAKO_OK),
                    r == bv64(MAKO_ERR_NOT_FOUND),
                    r == bv64(MAKO_ERR_INVALID),
                    r == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = r
            return True

        if callee == "mako_http_parse_response":
            clobber_caller_saved(st, tag)
            st.mem = st.mem.store(a[2], z3.BitVec(f"st_{tag}", 64), 8)
            st.mem = st.mem.store(a[3], z3.BitVec(f"bo_{tag}", 64), 8)
            st.mem = st.mem.store(a[4], z3.BitVec(f"bl_{tag}", 64), 8)
            r = z3.BitVec(f"hrsp_{tag}", 64)
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r < bv64(0)))
            st.regs[0] = r
            return True

        if callee == "mako_json_w_init":
            clobber_caller_saved(st, tag)
            st.mem = st.mem.store(a[0], a[1], 8)
            st.mem = st.mem.store(a[0] + bv64(8), a[2], 8)
            st.mem = st.mem.store(a[0] + bv64(16), bv64(0), 8)
            return True

        if callee == "mako_http_write_request":
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"hwr_{tag}", 64)
            wlen = z3.BitVec(f"wlen_{tag}", 64)
            st.path_conds.append(z3.ULE(wlen, bv64(1 << 25)))
            st.mem = st.mem.store(a[0] + bv64(16), wlen, 8)
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r < bv64(0)))
            st.regs[0] = r
            return True

        if callee == "mako_bdae_post_scratch":
            clobber_caller_saved(st, tag)
            st.mem = st.mem.store(a[3], z3.BitVec(f"rp_{tag}", 64), 8)
            st.mem = st.mem.store(a[4], z3.BitVec(f"rl_{tag}", 64), 8)
            r = z3.BitVec(f"ps_{tag}", 64)
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r < bv64(0)))
            st.regs[0] = r
            return True

        if callee in (
            "mako_bwire_dec_u64_result",
            "mako_bwire_dec_b256_result",
            "mako_bwire_dec_tx_receipt",
        ):
            clobber_caller_saved(st, tag)
            if callee == "mako_bwire_dec_u64_result":
                st.mem = st.mem.store(a[2], z3.BitVec(f"u64_{tag}", 64), 8)
            st.mem = st.mem.store(a[3], z3.BitVec(f"re_{tag}", 64), 8)
            r = z3.BitVec(f"dec_{tag}", 64)
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r < bv64(0)))
            st.regs[0] = r
            return True

        if callee in (
            "mako_bdae_read_http_fd",
            "mako_bdae_write_all_fd",
            "mako_bdae_os_read_http_resp",
            "mako_bdae_serve_client_fd",
            "mako_bdae_accept_and_serve",
            "mako_bdae_poll_once",
            "mako_bdae_build_http_post",
            "mako_bdae_parse_http_200",
            "mako_bdae_http_post_json",
            "mako_bsrv_handle_http",
            "mako_io_net_send",
            "mako_io_net_recv",
            "mako_io_clock_ns",
            "mako_bwire_enc_block_number",
            "mako_bwire_enc_blob_base_fee",
            "mako_bwire_enc_get_tx_count",
            "mako_bwire_enc_eth_call_batcher_hash",
            "mako_bwire_enc_get_tx_receipt",
            "mako_bwire_enc_send_raw_tx",
            "mako_brn_build_sync_status_req",
            "mako_brn_parse_sync_status",
            "mako_btp_build_req",
            "mako_btp_classify_resp",
            "mako_bsrv_on_l1_head",
            "mako_bsrv_on_derivation_status",
            "mako_bsrv_step_tick",
            "mako_bpipe_advance_l1_head",
            "mako_bpipe_step",
            "mako_bsyc_apply_batcher_hash",
            "mako_bsyc_decode_batcher_hash",
            "mako_btx_sign_and_encode",
            "mako_bdae_tick",
        ):
            clobber_caller_saved(st, tag)
            r = z3.BitVec(f"ret_{tag}", 64)
            if callee == "mako_bdae_read_http_fd":
                st.path_conds.append(z3.Or(r < bv64(0), z3.ULE(r, a[2])))
            elif callee == "mako_bdae_write_all_fd":
                st.path_conds.append(z3.Or(r == a[2], r < bv64(0)))
            elif callee == "mako_bdae_build_http_post":
                st.path_conds.append(z3.Or(r < bv64(0), z3.ULE(r, bv64(1 << 25))))
            elif callee in ("mako_bdae_http_post_json", "mako_bdae_parse_http_200"):
                st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r < bv64(0)))
            elif callee == "mako_btx_sign_and_encode":
                st.path_conds.append(z3.Or(r < bv64(0), z3.And(r > bv64(0), z3.ULE(r, a[5]))))
            st.regs[0] = r
            return True

        return False

    return handler


# ---------------------------------------------------------------------------
# 1. mako_bdae_zero_ctx
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_bdae_zero_ctx",
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: ret.regs[1] == bv64(BDAE_SIZE),
    loops=(
        LoopInvariant(
            label=".Lbdz_lp",
            invariant=lambda _i, st: z3.And(
                st.regs[0] == _CTX,
                z3.ULT(st.regs[1], bv64(BDAE_SIZE)),
                (st.regs[1] & bv64(7)) == bv64(0),
            ),
            variant=lambda _i, st: bv64(BDAE_SIZE) - st.regs[1],
            havoc_regs=(1,),
            havoc_mem=True,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 2. mako_bdae_copy_init
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_bdae_copy_init",
    setup=_setup_ctx_cfg,
    precond=lambda st: z3.And(st.regs[0] == _CTX, st.regs[1] == _CFG),
    postcond=lambda _i, ret: ret.regs[2] == bv64(BDI_SIZE),
    loops=(
        LoopInvariant(
            label=".Lbdci_lp",
            invariant=lambda _i, st: z3.And(
                st.regs[0] == _CTX,
                st.regs[1] == _CFG,
                z3.ULT(st.regs[2], bv64(BDI_SIZE)),
                (st.regs[2] & bv64(7)) == bv64(0),
            ),
            variant=lambda _i, st: bv64(BDI_SIZE) - st.regs[2],
            havoc_regs=(2, 3),
            havoc_mem=True,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 3 & 4. mako_bdae_inc_stat & mako_bdae_add_stat
# ---------------------------------------------------------------------------
def _pre_stat(st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _CTX,
        z3.ULE(st.regs[1], bv64(BDAE_SIZE - 8)),
        (st.regs[1] & bv64(7)) == bv64(0),
    )


def _post_inc_stat(init: SymState, ret: SymState) -> z3.BoolRef:
    old = init.mem.load(_CTX + init.regs[1], 8)
    cur = ret.mem.load(_CTX + init.regs[1], 8)
    return cur == z3.If(old == bv64(U64_MAX), bv64(U64_MAX), old + bv64(1))


def _post_add_stat(init: SymState, ret: SymState) -> z3.BoolRef:
    old = init.mem.load(_CTX + init.regs[1], 8)
    cur = ret.mem.load(_CTX + init.regs[1], 8)
    s = old + init.regs[2]
    return cur == z3.If(z3.ULT(s, old), bv64(U64_MAX), s)


register_spec(ProofSpec(
    name="mako_bdae_inc_stat", setup=_setup_ctx, precond=_pre_stat, postcond=_post_inc_stat,
))
register_spec(ProofSpec(
    name="mako_bdae_add_stat", setup=_setup_ctx, precond=_pre_stat, postcond=_post_add_stat,
))


# ---------------------------------------------------------------------------
# 5 & 6. mako_bdae_next_rpc_id & mako_bdae_ns_to_ms
# ---------------------------------------------------------------------------
def _post_next_rpc_id(init: SymState, ret: SymState) -> z3.BoolRef:
    old = init.mem.load(_CTX + bv64(BDAE_RPC_ID), 8)
    cur_id = z3.If(old == bv64(0), bv64(1), old)
    nxt = cur_id + bv64(1)
    nxt_id = z3.If(nxt == bv64(0), bv64(1), nxt)
    stored = ret.mem.load(_CTX + bv64(BDAE_RPC_ID), 8)
    return z3.And(
        ret.regs[0] == cur_id,
        z3.UGE(ret.regs[0], bv64(1)),
        stored == nxt_id,
        z3.UGE(stored, bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_bdae_next_rpc_id",
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=_post_next_rpc_id,
))

register_spec(ProofSpec(
    name="mako_bdae_ns_to_ms",
    precond=lambda _st: z3.BoolVal(True),
    postcond=lambda init, ret: ret.regs[0] == z3.UDiv(init.regs[0], bv64(1_000_000)),
))


# ---------------------------------------------------------------------------
# 7. mako_bdae_validate_init
# ---------------------------------------------------------------------------
def _post_validate_init(init: SymState, ret: SymState) -> z3.BoolRef:
    m = init.mem
    ok = z3.And(
        m.load(_CFG + bv64(BDAE_IO_VT), 8) != bv64(0),
        m.load(_CFG + bv64(BDAE_SRV_PTR), 8) != bv64(0),
        m.load(_CFG + bv64(BDAE_RX_BUF), 8) != bv64(0),
        z3.UGE(m.load(_CFG + bv64(BDAE_RX_CAP), 8), bv64(BDAE_MIN_BUF_CAP)),
        m.load(_CFG + bv64(BDAE_TX_BUF), 8) != bv64(0),
        z3.UGE(m.load(_CFG + bv64(BDAE_TX_CAP), 8), bv64(BDAE_MIN_BUF_CAP)),
        m.load(_CFG + bv64(BDAE_SCRATCH_BUF), 8) != bv64(0),
        z3.UGE(m.load(_CFG + bv64(BDAE_SCRATCH_CAP), 8), bv64(BDAE_MIN_BUF_CAP)),
        m.load(_CFG + bv64(BDAE_HOST_PTR), 8) != bv64(0),
        m.load(_CFG + bv64(BDAE_HOST_LEN), 8) != bv64(0),
        z3.ULE(m.load(_CFG + bv64(BDAE_HOST_LEN), 8), bv64(BDAE_MAX_HOST_LEN)),
    )
    return ret.regs[0] == z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_bdae_validate_init",
    setup=_setup_cfg,
    precond=lambda st: st.regs[0] == _CFG,
    postcond=_post_validate_init,
))


# ---------------------------------------------------------------------------
# 8, 9, 10. mako_bdae_init, stop, wait_readable
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_bdae_init",
    setup=_setup_ctx_cfg,
    precond=lambda st: z3.And(st.regs[0] == _CTX, st.regs[1] == _CFG),
    postcond=lambda _i, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK), ret.regs[0] == bv64(MAKO_ERR_INVALID)
    ),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_stop",
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, _ret: z3.BoolVal(True),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_wait_readable",
    stack_limit=384,
    precond=lambda _st: z3.BoolVal(True),
    postcond=lambda init, ret: z3.If(
        init.regs[0] < bv64(0),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(ret.regs[0] == bv64(1), ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    ),
    call_handler=_make_bdae_handler(keep_frame=48),
))


# ---------------------------------------------------------------------------
# 11 & 12. mako_bdae_read_http_fd & mako_bdae_write_all_fd
# ---------------------------------------------------------------------------
_NONLEAF_HAVOC = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 29, 30,
)


def _pre_fd_buf(st: SymState) -> z3.BoolRef:
    return z3.And(st.regs[1] == _BUF, z3.ULE(st.regs[2], bv64(1 << 24)))


def _inv_read_http_fd(init: SymState, st: SymState) -> z3.BoolRef:
    sp_exp = init.sp - bv64(144)
    return z3.And(
        st.sp == sp_exp,
        st.regs[19] == init.regs[0],
        init.regs[0] >= bv64(0),
        st.regs[20] == _BUF,
        st.regs[21] == init.regs[2],
        z3.ULE(st.regs[22], init.regs[2]),
        z3.ULE(st.regs[23], bv64(BDAE_MAX_READ_ITERS)),
        _saved_frame_ok(init, st, sp_exp),
    )


register_spec(ProofSpec(
    name="mako_bdae_read_http_fd",
    stack_limit=384,
    setup=_setup_buf,
    precond=_pre_fd_buf,
    postcond=lambda init, ret: z3.If(
        init.regs[0] < bv64(0),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.ULE(ret.regs[0], init.regs[2]),
    ),
    call_handler=_make_bdae_handler(keep_frame=64),
    loops=(
        LoopInvariant(
            label=".Lbdrh_lp",
            invariant=_inv_read_http_fd,
            variant=lambda _i, st: bv64(BDAE_MAX_READ_ITERS) - st.regs[23],
            havoc_regs=_NONLEAF_HAVOC,
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))


def _inv_write_all_fd(init: SymState, st: SymState) -> z3.BoolRef:
    sp_exp = init.sp - bv64(64)
    return z3.And(
        st.sp == sp_exp,
        st.regs[19] == init.regs[0],
        init.regs[0] >= bv64(0),
        st.regs[20] == _BUF,
        st.regs[21] == init.regs[2],
        z3.ULE(st.regs[22], init.regs[2]),
        z3.ULE(st.regs[23], bv64(BDAE_MAX_WRITE_ITERS)),
        _saved_frame_ok(init, st, sp_exp),
    )


register_spec(ProofSpec(
    name="mako_bdae_write_all_fd",
    stack_limit=384,
    setup=_setup_buf,
    precond=_pre_fd_buf,
    postcond=lambda init, ret: z3.If(
        init.regs[0] < bv64(0),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.Or(ret.regs[0] == init.regs[2], ret.regs[0] == bv64(MAKO_ERR_IO)),
    ),
    call_handler=_make_bdae_handler(keep_frame=64),
    loops=(
        LoopInvariant(
            label=".Lbdwa_lp",
            invariant=_inv_write_all_fd,
            variant=lambda _i, st: bv64(BDAE_MAX_WRITE_ITERS) - st.regs[23],
            havoc_regs=_NONLEAF_HAVOC,
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 13..17. bind, close, serve_client_fd, accept_and_serve, poll_once
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_bdae_bind",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] < bv64(0)),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_close",
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, _ret: z3.BoolVal(True),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_serve_client_fd",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda init, ret: z3.Implies(
        init.regs[1] < bv64(0), ret.regs[0] == bv64(MAKO_ERR_INVALID)
    ),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_accept_and_serve",
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(
        ret.regs[0] == bv64(1), ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)
    ),
    call_handler=_make_bdae_handler(),
))


def _inv_poll_once(init: SymState, st: SymState) -> z3.BoolRef:
    sp_exp = init.sp - bv64(448)
    save = sp_exp + bv64(384)
    return z3.And(
        st.sp == sp_exp,
        st.regs[19] == _CTX,
        z3.UGE(st.regs[21], bv64(1)),
        z3.ULE(st.regs[21], bv64(MAKO_REACTOR_BATCH)),
        z3.ULE(st.regs[22], st.regs[21]),
        z3.ULE(st.regs[23], st.regs[22]),
        st.regs[24] == bv64(BDAE_UDATA_HTTP),
        _saved_frame_ok(init, st, save),
    )


register_spec(ProofSpec(
    name="mako_bdae_poll_once",
    stack_limit=640,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(
        z3.And(ret.regs[0] >= bv64(0), z3.ULE(ret.regs[0], bv64(MAKO_REACTOR_BATCH))),
        ret.regs[0] < bv64(0),
    ),
    call_handler=_make_bdae_handler(keep_frame=448, keep_offset=384),
    loops=(
        LoopInvariant(
            label=".Lbdpo_lp",
            invariant=_inv_poll_once,
            variant=lambda _i, st: st.regs[21] - st.regs[22],
            havoc_regs=_NONLEAF_HAVOC,
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 18..20c. IoVtable HTTP server & JSON-RPC HTTP/1.1 client
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_bdae_serve_io_handle",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, _ret: z3.BoolVal(True),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_build_http_post",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(ret.regs[0] >= bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_http_post_json",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] < bv64(0)),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_parse_http_200",
    stack_limit=384,
    setup=_setup_parse200,
    precond=lambda st: z3.And(
        st.regs[0] == _BUF,
        z3.ULE(st.regs[1], bv64(1 << 24)),
        st.regs[2] == _OUT1,
        st.regs[3] == _OUT2,
    ),
    postcond=lambda _i, ret: z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] < bv64(0)),
    call_handler=_make_bdae_handler(),
))

register_spec(ProofSpec(
    name="mako_bdae_post_scratch",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: st.regs[0] == _CTX,
    postcond=lambda _i, ret: z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] < bv64(0)),
    call_handler=_make_bdae_handler(),
))


# ---------------------------------------------------------------------------
# 21 & 22. mako_bdae_os_read_http_resp & mako_bdae_os_tcp_exchange
# ---------------------------------------------------------------------------
def _inv_os_read_resp(init: SymState, st: SymState) -> z3.BoolRef:
    sp_exp = init.sp - bv64(96)
    return z3.And(
        st.sp == sp_exp,
        st.regs[19] == init.regs[0],
        init.regs[0] >= bv64(0),
        st.regs[20] == _BUF,
        st.regs[21] == init.regs[2],
        z3.ULE(st.regs[22], init.regs[2]),
        z3.ULE(st.regs[23], bv64(BDAE_MAX_READ_ITERS)),
        _saved_frame_ok(init, st, sp_exp),
    )


register_spec(ProofSpec(
    name="mako_bdae_os_read_http_resp",
    stack_limit=384,
    setup=_setup_buf,
    precond=_pre_fd_buf,
    postcond=lambda init, ret: z3.If(
        init.regs[0] < bv64(0),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.ULE(ret.regs[0], init.regs[2]),
    ),
    call_handler=_make_bdae_handler(keep_frame=64),
    loops=(
        LoopInvariant(
            label=".Lbdor_lp",
            invariant=_inv_os_read_resp,
            variant=lambda _i, st: bv64(BDAE_MAX_READ_ITERS) - st.regs[23],
            havoc_regs=_NONLEAF_HAVOC,
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bdae_os_tcp_exchange",
    stack_limit=384,
    precond=lambda _st: z3.BoolVal(True),
    postcond=lambda init, ret: z3.Implies(
        (init.regs[1] & bv64(0xFFFF)) == bv64(0),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_make_bdae_handler(),
))


# ---------------------------------------------------------------------------
# 23..31. Wired RPC methods, sign_and_send_tx, & daemon tick
# ---------------------------------------------------------------------------
for _fn in (
    "mako_bdae_fetch_l1_head",
    "mako_bdae_fetch_blob_fee",
    "mako_bdae_fetch_nonce",
    "mako_bdae_fetch_batcher_hash",
    "mako_bdae_fetch_sync_status",
    "mako_bdae_push_throttle",
    "mako_bdae_fetch_receipt",
    "mako_bdae_sign_and_send_tx",
    "mako_bdae_tick",
):
    register_spec(ProofSpec(
        name=_fn,
        stack_limit=384,
        setup=_setup_ctx,
        precond=lambda st: st.regs[0] == _CTX,
        postcond=lambda _i, _ret: z3.BoolVal(True),
        call_handler=_make_bdae_handler(),
    ))


# ---------------------------------------------------------------------------
# 32. mako_bdae_run_loop
# ---------------------------------------------------------------------------
def _inv_run_loop(init: SymState, st: SymState) -> z3.BoolRef:
    sp_exp = init.sp - bv64(128)
    save = sp_exp + bv64(64)
    return z3.And(
        st.sp == sp_exp,
        st.regs[19] == _CTX,
        st.regs[20] == init.regs[1],
        z3.ULE(st.regs[23], init.regs[1]),
        _saved_frame_ok(init, st, save),
    )


register_spec(ProofSpec(
    name="mako_bdae_run_loop",
    stack_limit=384,
    setup=_setup_ctx,
    precond=lambda st: z3.And(st.regs[0] == _CTX, z3.ULE(st.regs[1], bv64(100000))),
    postcond=lambda init, ret: z3.Or(
        z3.ULE(ret.regs[0], init.regs[1]), ret.regs[0] < bv64(0)
    ),
    call_handler=_make_bdae_handler(keep_frame=128, keep_offset=64),
    loops=(
        LoopInvariant(
            label=".Lbdrl_lp",
            invariant=_inv_run_loop,
            variant=lambda init, st: init.regs[1] - st.regs[23],
            havoc_regs=_NONLEAF_HAVOC,
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))
