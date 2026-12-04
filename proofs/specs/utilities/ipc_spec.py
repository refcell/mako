"""100% formal machine-code proofs for src/utilities/io/ipc.S (AF_UNIX & NDJSON IPC)."""

from __future__ import annotations

import platform
from typing import List, Tuple

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_BOUNDS = -4 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_IO = -12 & 0xFFFFFFFFFFFFFFFF
_MAKO_ERR_NOT_FOUND = -13 & 0xFFFFFFFFFFFFFFFF
_RPC_ERR_PARSE = -32700 & 0xFFFFFFFFFFFFFFFF
_RPC_ERR_INVALID_REQ = -32600 & 0xFFFFFFFFFFFFFFFF

_AF_UNIX = 1
_MAX_PATH = 103
_SA_SIZE = 112
_MAX_MSG = 65536
_BUFR_SIZE = 48
_BUFW_SIZE = 40
_VT_SIZE = 64
_RPC_REQ_SIZE = 64
_CONN_TX = 48
_CONN_MAX_MSG = 88
_CONN_RX_MSGS = 96
_CONN_TX_MSGS = 104
_CONN_SIZE = 112
_JSON_W_LEN = 16
_JSON_W_SIZE = 24

_B0 = 0x20000000
_B1 = 0x20020000
_B2 = 0x20040000
_B3 = 0x20060000
_B4 = 0x20080000
_B5 = 0x200A0000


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


def _ipc_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_ipc_validate_path":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_path")
        ok = z3.Bool(f"vp_{tag}")
        plen = st.regs[1]
        st.path_conds.append(
            z3.Implies(ok, z3.And(z3.UGE(plen, bv64(1)), z3.ULE(plen, bv64(_MAX_PATH))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_ipc_zero_112":
        _check_slice(st, st.regs[0], bv64(_SA_SIZE), True, obs, f"{tag}_dst")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bufio_copy":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_ipc_build_sockaddr_un":
        _check_slice(st, st.regs[0], bv64(_SA_SIZE), True, obs, f"{tag}_sa")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_path")
        plen = st.regs[2]
        ok = z3.Bool(f"bsa_{tag}")
        st.path_conds.append(
            z3.Implies(ok, z3.And(z3.UGE(plen, bv64(1)), z3.ULE(plen, bv64(_MAX_PATH))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, plen + bv64(3), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_os_unlink":
        _check_slice(st, st.regs[0], bv64(1), False, obs, f"{tag}_path")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"unlk_{tag}", 64)
        return
    if target == "mako_os_socket":
        obs.append((f"{tag}_dom", z3.Implies(pcond, st.regs[0] == bv64(_AF_UNIX))))
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"sock_{tag}", 64)
        return
    if target in ("mako_os_bind", "mako_os_connect"):
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_sa")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"bc_{tag}", 64)
        return
    if target == "mako_os_listen":
        obs.append(
            (
                f"{tag}_bl",
                z3.Implies(
                    pcond,
                    z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(128))),
                ),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"lsn_{tag}", 64)
        return
    if target == "mako_os_accept":
        obs.append((f"{tag}_fd", z3.Implies(pcond, st.regs[0] >= bv64(0))))
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"acc_{tag}", 64)
        return
    if target == "mako_os_close":
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(0)
        return
    if target == "mako_kqueue_set_nonblock":
        obs.append((f"{tag}_fd", z3.Implies(pcond, st.regs[0] >= bv64(0))))
        ok = z3.Bool(f"nb_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_IO))
        return
    if target == "mako_bufr_init":
        _check_slice(st, st.regs[0], bv64(_BUFR_SIZE), True, obs, f"{tag}_r")
        _check_slice(st, st.regs[1], bv64(_VT_SIZE), False, obs, f"{tag}_vt")
        _check_slice(st, st.regs[2], st.regs[3], True, obs, f"{tag}_buf")
        ok = z3.Bool(f"bri_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_bufw_init":
        _check_slice(st, st.regs[0], bv64(_BUFW_SIZE), True, obs, f"{tag}_w")
        _check_slice(st, st.regs[1], bv64(_VT_SIZE), False, obs, f"{tag}_vt")
        _check_slice(st, st.regs[2], st.regs[3], True, obs, f"{tag}_buf")
        ok = z3.Bool(f"bwi_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        return
    if target == "mako_bufr_read_line":
        _check_slice(st, st.regs[0], bv64(_BUFR_SIZE), True, obs, f"{tag}_r")
        _check_slice(st, st.regs[1], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[3], bv64(8), True, obs, f"{tag}_olen")
        cap = st.regs[2]
        olen_ptr = st.regs[3]
        rc = z3.BitVec(f"brl_rc_{tag}", 64)
        n = z3.BitVec(f"brl_n_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(rc == bv64(_MAKO_OK), z3.ULE(n, cap)),
                rc == bv64(_MAKO_ERR_NOT_FOUND),
                rc == bv64(_MAKO_ERR_BOUNDS),
                rc == bv64(_MAKO_ERR_IO),
            )
        )
        st.mem = store_le(st.mem, olen_ptr, n, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_ipc_trim_eol":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_buf")
        ln = st.regs[1]
        trimmed = z3.BitVec(f"tr_{tag}", 64)
        st.path_conds.append(z3.ULE(trimmed, ln))
        clobber_caller_saved(st, tag)
        st.regs[0] = trimmed
        return
    if target == "mako_ipc_has_newline":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_buf")
        has_nl = z3.Bool(f"nl_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(has_nl, bv64(1), bv64(0))
        return
    if target == "mako_bufw_write":
        _check_slice(st, st.regs[0], bv64(_BUFW_SIZE), True, obs, f"{tag}_w")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_src")
        ok = z3.Bool(f"bww_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_IO))
        return
    if target == "mako_bufw_flush":
        _check_slice(st, st.regs[0], bv64(_BUFW_SIZE), True, obs, f"{tag}_w")
        ok = z3.Bool(f"bwf_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_IO))
        return
    if target == "mako_ipc_read_msg":
        _check_slice(st, st.regs[0], bv64(_CONN_SIZE), True, obs, f"{tag}_conn")
        _check_slice(st, st.regs[1], st.regs[2], True, obs, f"{tag}_dst")
        _check_slice(st, st.regs[3], bv64(8), True, obs, f"{tag}_olen")
        cap = st.regs[2]
        olen_ptr = st.regs[3]
        rc = z3.BitVec(f"irm_rc_{tag}", 64)
        n = z3.BitVec(f"irm_n_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(rc == bv64(_MAKO_OK), z3.ULE(n, cap)),
                rc == bv64(_MAKO_ERR_NOT_FOUND),
                rc == bv64(_MAKO_ERR_BOUNDS),
                rc == bv64(_MAKO_ERR_INVALID),
                rc == bv64(_MAKO_ERR_IO),
            )
        )
        st.mem = store_le(st.mem, olen_ptr, n, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_ipc_write_msg":
        _check_slice(st, st.regs[0], bv64(_CONN_SIZE), True, obs, f"{tag}_conn")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_msg")
        rc = z3.BitVec(f"iwm_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rc == bv64(_MAKO_OK),
                rc == bv64(_MAKO_ERR_INVALID),
                rc == bv64(_MAKO_ERR_BOUNDS),
                rc == bv64(_MAKO_ERR_IO),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_rpc_parse_req":
        _check_slice(st, st.regs[0], st.regs[2], False, obs, f"{tag}_buf")
        _check_slice(st, st.regs[3], bv64(_RPC_REQ_SIZE), True, obs, f"{tag}_req")
        rc = z3.BitVec(f"rpr_rc_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rc == bv64(_MAKO_OK),
                rc == bv64(_RPC_ERR_PARSE),
                rc == bv64(_RPC_ERR_INVALID_REQ),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_rpc_write_result":
        _check_slice(st, st.regs[0], bv64(_JSON_W_SIZE), True, obs, f"{tag}_jw")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_id")
        _check_slice(st, st.regs[3], st.regs[4], False, obs, f"{tag}_res")
        jw = st.regs[0]
        cap = load_le(st.mem, jw + bv64(8), 8)
        ok = z3.Bool(f"rwr_{tag}")
        wlen = z3.BitVec(f"rwr_len_{tag}", 64)
        st.path_conds.append(z3.Implies(ok, z3.And(z3.UGE(wlen, bv64(1)), z3.ULE(wlen, cap))))
        st.mem = store_le(st.mem, jw + bv64(_JSON_W_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_BOUNDS))
        return
    if target == "mako_rpc_write_error":
        _check_slice(st, st.regs[0], bv64(_JSON_W_SIZE), True, obs, f"{tag}_jw")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_id")
        jw = st.regs[0]
        cap = load_le(st.mem, jw + bv64(8), 8)
        ok = z3.Bool(f"rwe_{tag}")
        wlen = z3.BitVec(f"rwe_len_{tag}", 64)
        st.path_conds.append(z3.Implies(ok, z3.And(z3.UGE(wlen, bv64(1)), z3.ULE(wlen, cap))))
        st.mem = store_le(st.mem, jw + bv64(_JSON_W_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_BOUNDS))
        return
    raise AssertionError(f"unexpected callee in ipc_spec: {target}")


# 1. mako_ipc_zero_112(dst)
register_spec(
    ProofSpec(
        name="mako_ipc_zero_112",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), bv64(_SA_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        loops=[
            LoopInvariant(
                label=".Lipcz_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[1], bv64(_SA_SIZE)),
                    (st.regs[1] & bv64(7)) == bv64(0),
                ),
                variant=lambda e, st: bv64(_SA_SIZE) - st.regs[1],
                havoc_regs=[1],
                havoc_mem=True,
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
    )
)


# 2. mako_ipc_validate_path(path, len)
register_spec(
    ProofSpec(
        name="mako_ipc_validate_path",
        setup=lambda st: st.regions.append(MemRegion("path", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
        ),
        loops=[
            LoopInvariant(
                label=".Lipcv_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(_MAX_PATH)),
                    z3.ULE(st.regs[2], st.regs[1]),
                ),
                variant=lambda e, st: st.regs[1] - st.regs[2],
                havoc_regs=[2, 3],
            )
        ],
        postcond=lambda e, r: z3.If(
            z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(_MAX_PATH))),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
        ),
    )
)


# 3. mako_ipc_build_sockaddr_un(sa_112, path, len)
def _post_build_sa(e, r):
    is_darwin = platform.system() == "Darwin"
    sa, plen = e.regs[0], e.regs[2]
    alen = plen + bv64(3)
    if is_darwin:
        hdr_ok = z3.And(
            load_le(r.mem, sa, 1) == z3.Extract(7, 0, alen),
            load_le(r.mem, sa + bv64(1), 1) == z3.BitVecVal(_AF_UNIX, 8),
        )
    else:
        hdr_ok = load_le(r.mem, sa, 2) == z3.BitVecVal(_AF_UNIX, 16)
    return z3.Or(
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.And(
            r.regs[0] == alen,
            z3.UGE(r.regs[0], bv64(4)),
            z3.ULE(r.regs[0], bv64(_MAX_PATH + 3)),
            hdr_ok,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ipc_build_sockaddr_un",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("sa", bv64(_B0), bv64(_SA_SIZE), True),
                MemRegion("path", bv64(_B1), st.regs[2], False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
        ),
        call_handler=_ipc_call_handler,
        postcond=_post_build_sa,
    )
)


# 4. mako_ipc_listen_os(path, path_len, backlog)
register_spec(
    ProofSpec(
        name="mako_ipc_listen_os",
        setup=lambda st: st.regions.append(MemRegion("path", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] >= bv64(0),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_IO),
        ),
    )
)


# 5. mako_ipc_connect_os(path, path_len)
register_spec(
    ProofSpec(
        name="mako_ipc_connect_os",
        setup=lambda st: st.regions.append(MemRegion("path", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] >= bv64(0),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_IO),
        ),
    )
)


# 6. mako_ipc_accept_os(listen_fd)
register_spec(
    ProofSpec(
        name="mako_ipc_accept_os",
        precond=lambda st: z3.BoolVal(True),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.If(
            e.regs[0] < bv64(0),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.Or(r.regs[0] >= bv64(0), r.regs[0] == bv64(_MAKO_ERR_IO)),
        ),
    )
)


# 7. mako_ipc_trim_eol(buf, len)
def _post_trim_eol(e, r):
    buf, ln = e.regs[0], e.regs[1]
    l1 = z3.If(
        ln == bv64(0),
        bv64(0),
        z3.If(
            load_le(e.mem, buf + ln - bv64(1), 1) == z3.BitVecVal(0x0A, 8),
            ln - bv64(1),
            ln,
        ),
    )
    l2 = z3.If(
        l1 == bv64(0),
        bv64(0),
        z3.If(
            load_le(e.mem, buf + l1 - bv64(1), 1) == z3.BitVecVal(0x0D, 8),
            l1 - bv64(1),
            l1,
        ),
    )
    return r.regs[0] == l2


register_spec(
    ProofSpec(
        name="mako_ipc_trim_eol",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
        ),
        postcond=_post_trim_eol,
    )
)


# 8. mako_ipc_has_newline(buf, len)
register_spec(
    ProofSpec(
        name="mako_ipc_has_newline",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
        ),
        loops=[
            LoopInvariant(
                label=".Lipcn_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(e.regs[1], bv64(_MAX_MSG)),
                    z3.ULE(st.regs[2], st.regs[1]),
                ),
                variant=lambda e, st: st.regs[1] - st.regs[2],
                havoc_regs=[2, 3],
            )
        ],
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)


# 9. mako_ipc_conn_init(conn, vt, rx_buf, rx_cap, tx_buf, tx_cap, max_msg)
register_spec(
    ProofSpec(
        name="mako_ipc_conn_init",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("vt", bv64(_B1), bv64(_VT_SIZE), False),
                MemRegion("rxb", bv64(_B2), st.regs[3], True),
                MemRegion("txb", bv64(_B3), st.regs[5], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[3], bv64(_MAX_MSG)),
            z3.ULE(st.regs[5], bv64(_MAX_MSG)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.If(
            z3.Or(e.regs[6] == bv64(0), z3.UGT(e.regs[6], bv64(_MAX_MSG))),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.And(
                z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
                z3.Implies(
                    r.regs[0] == bv64(_MAKO_OK),
                    z3.And(
                        load_le(r.mem, e.regs[0] + bv64(_CONN_MAX_MSG), 8) == e.regs[6],
                        load_le(r.mem, e.regs[0] + bv64(_CONN_RX_MSGS), 8) == bv64(0),
                        load_le(r.mem, e.regs[0] + bv64(_CONN_TX_MSGS), 8) == bv64(0),
                    ),
                ),
            ),
        ),
    )
)


# 10. mako_ipc_read_msg(conn, dst, dst_cap, out_len)
def _post_read_msg(e, r):
    conn, dcap, olen = e.regs[0], e.regs[2], e.regs[3]
    mmax = load_le(e.mem, conn + bv64(_CONN_MAX_MSG), 8)
    rx0 = load_le(e.mem, conn + bv64(_CONN_RX_MSGS), 8)
    eff = z3.If(z3.ULE(dcap, mmax), dcap, mmax)
    sat_rx = z3.If(rx0 == bv64(0xFFFFFFFFFFFFFFFF), rx0, rx0 + bv64(1))
    bad = z3.Or(
        dcap == bv64(0),
        mmax == bv64(0),
        z3.UGT(dcap, bv64(_MAX_MSG)),
        z3.UGT(mmax, bv64(_MAX_MSG)),
    )
    return z3.If(
        bad,
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.And(
            z3.Or(
                r.regs[0] == bv64(_MAKO_OK),
                r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                r.regs[0] == bv64(_MAKO_ERR_IO),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, olen, 8), eff),
                    load_le(r.mem, conn + bv64(_CONN_RX_MSGS), 8) == sat_rx,
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ipc_read_msg",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("dst", bv64(_B1), st.regs[2], True),
                MemRegion("olen", bv64(_B2), bv64(8), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_MSG + 16)),
        ),
        call_handler=_ipc_call_handler,
        postcond=_post_read_msg,
    )
)


# 11. mako_ipc_write_msg(conn, msg, msg_len)
def _post_write_msg(e, r):
    conn, mlen = e.regs[0], e.regs[2]
    mmax = load_le(e.mem, conn + bv64(_CONN_MAX_MSG), 8)
    tx0 = load_le(e.mem, conn + bv64(_CONN_TX_MSGS), 8)
    sat_tx = z3.If(tx0 == bv64(0xFFFFFFFFFFFFFFFF), tx0, tx0 + bv64(1))
    return z3.If(
        z3.Or(mlen == bv64(0), mmax == bv64(0), z3.UGT(mmax, bv64(_MAX_MSG))),
        r.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            z3.UGT(mlen, mmax),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.And(
                z3.Or(
                    r.regs[0] == bv64(_MAKO_OK),
                    r.regs[0] == bv64(_MAKO_ERR_INVALID),
                    r.regs[0] == bv64(_MAKO_ERR_IO),
                ),
                z3.Implies(
                    r.regs[0] == bv64(_MAKO_OK),
                    load_le(r.mem, conn + bv64(_CONN_TX_MSGS), 8) == sat_tx,
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ipc_write_msg",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("msg", bv64(_B1), st.regs[2], False),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_MSG + 16)),
        ),
        call_handler=_ipc_call_handler,
        postcond=_post_write_msg,
    )
)


# 12. mako_ipc_read_rpc(conn, buf, buf_cap, out_len, req_out)
register_spec(
    ProofSpec(
        name="mako_ipc_read_rpc",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("buf", bv64(_B1), st.regs[2], True),
                MemRegion("olen", bv64(_B2), bv64(8), True),
                MemRegion("req", bv64(_B3), bv64(_RPC_REQ_SIZE), True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_MAKO_OK),
                r.regs[0] == bv64(_RPC_ERR_PARSE),
                r.regs[0] == bv64(_RPC_ERR_INVALID_REQ),
                r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
                r.regs[0] == bv64(_MAKO_ERR_IO),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
                ),
            ),
        ),
    )
)


# 13. mako_ipc_write_rpc_result(conn, id_raw, id_len, res_json, res_len, scratch, scratch_cap)
register_spec(
    ProofSpec(
        name="mako_ipc_write_rpc_result",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("id", bv64(_B1), st.regs[2], False),
                MemRegion("res", bv64(_B2), st.regs[4], False),
                MemRegion("scr", bv64(_B3), st.regs[6], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[5] == bv64(_B3),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
            z3.ULE(st.regs[4], bv64(_MAX_MSG)),
            z3.ULE(st.regs[6], bv64(_MAX_MSG + 16)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.If(
            z3.Or(e.regs[6] == bv64(0), z3.UGT(e.regs[6], bv64(_MAX_MSG))),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.Or(
                r.regs[0] == bv64(_MAKO_OK),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                r.regs[0] == bv64(_MAKO_ERR_IO),
            ),
        ),
    )
)


# 14. mako_ipc_write_rpc_error(conn, id_raw, id_len, code, scratch, scratch_cap)
register_spec(
    ProofSpec(
        name="mako_ipc_write_rpc_error",
        setup=lambda st: st.regions.extend(
            [
                MemRegion("conn", bv64(_B0), bv64(_CONN_SIZE), True),
                MemRegion("id", bv64(_B1), st.regs[2], False),
                MemRegion("scr", bv64(_B2), st.regs[5], True),
            ]
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[4] == bv64(_B2),
            z3.ULE(st.regs[2], bv64(_MAX_MSG)),
            z3.ULE(st.regs[5], bv64(_MAX_MSG + 16)),
        ),
        call_handler=_ipc_call_handler,
        postcond=lambda e, r: z3.If(
            z3.Or(e.regs[5] == bv64(0), z3.UGT(e.regs[5], bv64(_MAX_MSG))),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.Or(
                r.regs[0] == bv64(_MAKO_OK),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                r.regs[0] == bv64(_MAKO_ERR_IO),
            ),
        ),
    )
)
