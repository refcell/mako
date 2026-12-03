"""100% formal machine-code proofs for src/utilities/rpc/rpc.S (JSON-RPC 2.0)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_RPC_REQ_SIZE = 64
_RPC_ROUTE_SIZE = 24
_JW_SIZE = 24

_ERR_INVALID = -1
_ERR_BOUNDS = -4
_ERR_NOT_FOUND = -13
_RPC_PARSE = -32700
_RPC_INVREQ = -32600
_RPC_NOMETH = -32601


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _pos_ok(buf_r: z3.BitVecRef, pos: z3.BitVecRef, n: z3.BitVecRef, breg: MemRegion) -> z3.BoolRef:
    return z3.And(buf_r == breg.base, z3.ULE(pos, n), z3.ULE(n, breg.length))


# --- 1. mako_rpc_check_v2 ---


def _setup_check_v2(st: SymState) -> None:
    buf, off, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("buf", buf, off + n, writable=False))
    st.path_conds.append(z3.ULE(off, off + n))


def _post_check_v2(e: SymState, r: SymState) -> z3.BoolRef:
    buf, off, n = e.regs[0], e.regs[1], e.regs[2]
    is_v2 = z3.And(
        n == bv64(5),
        load_le(e.mem, buf + off, 4) == z3.BitVecVal(0x302E3222, 32),
        load_le(e.mem, buf + off + bv64(4), 1) == z3.BitVecVal(34, 8),
    )
    return z3.And(r.regs[0] == z3.If(is_v2, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rpc_check_v2",
    setup=_setup_check_v2,
    postcond=_post_check_v2,
))


# --- Shared compositional call handler for rpc.S ---


def _rpc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    breg = st.regions[0]
    if target == "mako_json_skip_ws":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"ws_0x{st.pc:x}", z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg))
        ))
        clobber_caller_saved(st, f"ws_{st.steps}")
        res = z3.BitVec(f"ws_ret_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, pos), z3.ULE(res, n)))
        st.regs[0] = res
        return
    if target == "mako_json_peek_byte":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"pk_0x{st.pc:x}", z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg))
        ))
        clobber_caller_saved(st, f"pk_{st.steps}")
        ch = z3.BitVec(f"pk_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.ULT(pos, n), z3.ULE(ch, bv64(255))),
            z3.And(pos == n, ch == bv64(-1)),
        ))
        st.regs[0] = ch
        return
    if target == "mako_json_obj_get":
        pos, n, vo, vl = st.regs[1], st.regs[2], st.regs[5], st.regs[6]
        check_mem_access(st, vo, 8, True, obligations, f"og_vo_0x{st.pc:x}")
        check_mem_access(st, vl, 8, True, obligations, f"og_vl_0x{st.pc:x}")
        obligations.append((
            f"og_0x{st.pc:x}", z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg))
        ))
        clobber_caller_saved(st, f"og_{st.steps}")
        rc = z3.BitVec(f"og_rc_{st.steps}", 64)
        vov = z3.BitVec(f"og_vo_{st.steps}", 64)
        vlv = z3.BitVec(f"og_vl_{st.steps}", 64)
        st.mem = st.mem.store(vo, vov, 8).store(vl, vlv, 8)
        st.path_conds.append(z3.Or(
            z3.And(
                rc == bv64(0),
                z3.UGE(vlv, bv64(1)),
                z3.ULE(vov, vov + vlv),
                z3.ULE(vov + vlv, n),
            ),
            rc == bv64(_ERR_NOT_FOUND),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_rpc_check_v2":
        off, n = st.regs[1], st.regs[2]
        obligations.append((
            f"v2_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(st.regs[0] == breg.base, z3.ULE(off, off + n), z3.ULE(off + n, breg.length)),
            ),
        ))
        clobber_caller_saved(st, f"v2_{st.steps}")
        rc = z3.BitVec(f"v2_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_rpc_parse_req_opt":
        pos, n, out = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, out, _RPC_REQ_SIZE, True, obligations, f"po_out_0x{st.pc:x}")
        obligations.append((
            f"po_0x{st.pc:x}", z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg))
        ))
        clobber_caller_saved(st, f"po_{st.steps}")
        rc = z3.BitVec(f"po_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(_RPC_PARSE), rc == bv64(_RPC_INVREQ))
        )
        st.regs[0] = rc
        return
    if target == "mako_json_bytes_eq":
        clobber_caller_saved(st, f"beq_{st.steps}")
        rc = z3.BitVec(f"beq_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_json_skip_value":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"sv_0x{st.pc:x}", z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg))
        ))
        clobber_caller_saved(st, f"sv_{st.steps}")
        res = z3.BitVec(f"sv_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.ULT(pos, res), z3.ULE(res, n)),
            res == bv64(_ERR_INVALID),
            res == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = res
        return
    if target in ("mako_json_w_raw", "mako_json_w_byte", "mako_rpc_write_id_pfx"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wr_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"wr_{st.steps}")
        rc = z3.BitVec(f"wr_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_i64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"i64d_0x{st.pc:x}")
        clobber_caller_saved(st, f"i64d_{st.steps}")
        ln = z3.BitVec(f"i64d_ln_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(20))))
        st.regs[0] = ln
        return
    if target == "mako_rpc_err_msg":
        out_p = st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"rem_0x{st.pc:x}")
        clobber_caller_saved(st, f"rem_{st.steps}")
        mp = z3.BitVec(f"rem_ptr_{st.steps}", 64)
        ml = z3.BitVec(f"rem_len_{st.steps}", 64)
        st.mem = st.mem.store(out_p, mp, 8)
        st.path_conds.append(z3.And(z3.UGE(ml, bv64(11)), z3.ULE(ml, bv64(16))))
        st.regs[0] = ml
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 2. mako_rpc_is_batch ---


def _setup_is_batch(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1 << 60)))


register_spec(ProofSpec(
    name="mako_rpc_is_batch",
    setup=_setup_is_batch,
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(_RPC_PARSE)
    ),
))


# --- 3..4. mako_rpc_parse_req_opt & mako_rpc_parse_req ---


def _setup_parse_req(st: SymState) -> None:
    buf, pos, n, out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("out", out, bv64(_RPC_REQ_SIZE), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        z3.ULE(n, bv64(1 << 60)),
        _disjoint(buf, n, out, bv64(_RPC_REQ_SIZE)),
    ])


register_spec(ProofSpec(
    name="mako_rpc_parse_req_opt",
    setup=_setup_parse_req,
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_PARSE), r.regs[0] == bv64(_RPC_INVREQ)
    ),
))


register_spec(ProofSpec(
    name="mako_rpc_parse_req",
    setup=_setup_parse_req,
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_PARSE), r.regs[0] == bv64(_RPC_INVREQ)
    ),
))


# --- 5. mako_rpc_route_lookup ---


def _setup_route_lookup(st: SymState) -> None:
    routes, cnt, meth, mlen, hout = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    tbl_bytes = cnt * bv64(_RPC_ROUTE_SIZE)
    st.regions.extend([
        MemRegion("routes", routes, tbl_bytes, writable=False),
        MemRegion("meth", meth, mlen, writable=False),
        MemRegion("hout", hout, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(cnt, bv64(1024)),
        _disjoint(routes, tbl_bytes, hout, bv64(8)),
        _disjoint(meth, mlen, hout, bv64(8)),
    ])


register_spec(ProofSpec(
    name="mako_rpc_route_lookup",
    setup=_setup_route_lookup,
    call_handler=_rpc_call_handler,
    loops=(
        LoopInvariant(
            label=".Lrpc_rl_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[24],
            havoc_regs=(0, 1, 2, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_NOMETH)),
))


# --- 6..9. Error & Result Writers ---


register_spec(ProofSpec(
    name="mako_rpc_err_msg",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[1], bv64(8), writable=True)),
    postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(11)), z3.ULE(r.regs[0], bv64(16))),
))


def _setup_w_rpc(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))


for _wfn in ("mako_rpc_write_id_pfx", "mako_rpc_write_result", "mako_rpc_write_error"):
    register_spec(ProofSpec(
        name=_wfn,
        setup=_setup_w_rpc,
        call_handler=_rpc_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


# --- 10. mako_rpc_batch_next ---


def _setup_batch_next(st: SymState) -> None:
    buf, pos, n, io, il, np = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    )
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("io", io, bv64(8), writable=True),
        MemRegion("il", il, bv64(8), writable=True),
        MemRegion("np", np, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        z3.ULE(n, bv64(1 << 60)),
        _disjoint(buf, n, io, bv64(8)),
        _disjoint(buf, n, il, bv64(8)),
        _disjoint(buf, n, np, bv64(8)),
        _disjoint(io, bv64(8), il, bv64(8)),
        _disjoint(io, bv64(8), np, bv64(8)),
        _disjoint(il, bv64(8), np, bv64(8)),
    ])


def _post_batch_next(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, io, il, np = e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    iov = load_le(r.mem, io, 8)
    ilv = load_le(r.mem, il, 8)
    npv = load_le(r.mem, np, 8)
    yielded = z3.And(
        r.regs[0] == bv64(1),
        z3.UGE(ilv, bv64(1)),
        z3.ULE(iov, iov + ilv),
        z3.ULE(iov + ilv, n),
        z3.ULT(pos, npv),
        z3.ULE(npv, n),
    )
    ended = z3.And(r.regs[0] == bv64(0), z3.ULT(pos, npv), z3.ULE(npv, n))
    return z3.Or(yielded, ended, r.regs[0] == bv64(_RPC_PARSE))


register_spec(ProofSpec(
    name="mako_rpc_batch_next",
    setup=_setup_batch_next,
    call_handler=_rpc_call_handler,
    postcond=_post_batch_next,
))
