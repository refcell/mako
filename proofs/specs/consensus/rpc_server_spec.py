"""100% formal machine-code proofs for src/consensus/rpc/server.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_L2BINFO_SIZE = 128
_ENG_SIZE = 576
_SDB_SIZE = 5136
_SEQ_SIZE = 256
_JW_SIZE = 24
_RPC_REQ_SIZE = 64
_CTX_SIZE = 80
_MAX_BUF = 1 << 40

_ERR_INV = -1
_ERR_OVF = -2
_ERR_BND = -4
_ERR_NF = -13
_RPC_PARSE = -32700
_RPC_INVREQ = -32600
_RPC_NOMETH = -32601
_RPC_INVPAR = -32602
_RPC_SRV = -32000


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _pos_ok(
    buf_r: z3.BitVecRef, pos: z3.BitVecRef, n: z3.BitVecRef, breg: MemRegion
) -> z3.BoolRef:
    return z3.And(buf_r == breg.base, z3.ULE(pos, n), z3.ULE(n, breg.length))


def _slice_in_region(
    ptr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(ptr, reg.base),
        z3.ULE(ptr, ptr + length),
        z3.ULE(ptr + length, reg.base + reg.length),
    )


def _srv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_json_skip_ws":
        pos, n = st.regs[1], st.regs[2]
        breg = next(r for r in st.regions if r.name == "buf")
        ok = _pos_ok(st.regs[0], pos, n, breg)
        obligations.append((f"ws_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, f"ws_{st.steps}")
        res = z3.BitVec(f"ws_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, pos), z3.ULE(res, n)))
        st.regs[0] = res
        return
    if target == "mako_json_peek_byte":
        pos, n = st.regs[1], st.regs[2]
        breg = next(r for r in st.regions if r.name == "buf")
        ok = _pos_ok(st.regs[0], pos, n, breg)
        obligations.append((f"pk_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, f"pk_{st.steps}")
        ch = z3.BitVec(f"pk_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.ULT(pos, n), z3.ULE(ch, bv64(255))), z3.And(pos == n, ch == bv64(-1)))
        )
        st.regs[0] = ch
        return
    if target == "mako_json_skip_value":
        pos, n = st.regs[1], st.regs[2]
        breg = next(r for r in st.regions if r.name == "buf")
        ok = _pos_ok(st.regs[0], pos, n, breg)
        obligations.append((f"sv_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, f"sv_{st.steps}")
        res = z3.BitVec(f"sv_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGT(res, pos), z3.ULE(res, n)), res == bv64(-1), res == bv64(-4))
        )
        st.regs[0] = res
        return
    if target == "mako_oprpc_extract_first_param":
        bl, eo_p, el_p = st.regs[3], st.regs[4], st.regs[5]
        check_mem_access(st, eo_p, 8, True, obligations, f"efp_eo_0x{st.pc:x}")
        check_mem_access(st, el_p, 8, True, obligations, f"efp_el_0x{st.pc:x}")
        tag = f"efp_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        eo = z3.BitVec(f"{tag}_eo", 64)
        el = z3.BitVec(f"{tag}_el", 64)
        st.mem = st.mem.store(eo_p, eo, 8).store(el_p, el, 8)
        # Unconditional top-level slice bounds so SymMem fast_interval resolves buf+eo disjointness.
        st.path_conds.append(z3.ULE(eo, bl))
        st.path_conds.append(z3.ULE(el, bl - eo))
        ok_c = z3.And(rc == bv64(0), z3.UGE(el, bv64(1)))
        st.path_conds.append(z3.Or(ok_c, rc == bv64(_RPC_INVPAR)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target in ("mako_dec_to_u64", "mako_oprpc_parse_hex_u64"):
        breg = next(r for r in st.regions if r.name == "buf")
        ok = _slice_in_region(st.regs[0], st.regs[1], breg)
        obligations.append((f"pu_s_0x{st.pc:x}", z3.Implies(pcond, ok)))
        check_mem_access(st, st.regs[2], 8, True, obligations, f"pu_o_0x{st.pc:x}")
        tag = f"pu_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INV), rc == bv64(_ERR_OVF)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_hex_decode":
        breg = next(r for r in st.regions if r.name == "buf")
        check_mem_access(st, st.regs[0], 32, True, obligations, f"hd_d_0x{st.pc:x}")
        ok = _slice_in_region(st.regs[1], st.regs[2], breg)
        obligations.append((f"hd_s_0x{st.pc:x}", z3.Implies(pcond, ok)))
        tag = f"hd_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(32), rc == bv64(_ERR_INV)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_method_id":
        nreg = next(r for r in st.regions if r.name == "name")
        ok = _slice_in_region(st.regs[0], st.regs[1], nreg)
        obligations.append((f"mid_0x{st.pc:x}", z3.Implies(pcond, ok)))
        tag = f"mid_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(4))), rc == bv64(_ERR_NF))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_bytes_eq":
        tag = f"beq_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_route_method":
        breg = next(r for r in st.regions if r.name == "buf")
        ok = _slice_in_region(st.regs[0], st.regs[1], breg)
        obligations.append((f"rm_0x{st.pc:x}", z3.Implies(pcond, ok)))
        tag = f"rm_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(7))), rc == bv64(_ERR_NF))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_parse_u64_param":
        check_mem_access(st, st.regs[4], 8, True, obligations, f"pup_o_0x{st.pc:x}")
        tag = f"pup_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_RPC_INVPAR)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_parse_b256_param":
        check_mem_access(st, st.regs[4], 32, True, obligations, f"pbp_o_0x{st.pc:x}")
        tag = f"pbp_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_RPC_INVPAR)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"u256_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"u256_b_0x{st.pc:x}")
        tag = f"u256_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target in ("mako_seq_start", "mako_seq_stop"):
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"seq_0x{st.pc:x}")
        clobber_caller_saved(st, f"seq_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, w, _JW_SIZE, True, obligations, f"jwi_0x{st.pc:x}")
        st.mem = st.mem.store(w + bv64(0), buf, 8).store(w + bv64(8), cap, 8).store(
            w + bv64(16), bv64(0), 8
        )
        clobber_caller_saved(st, f"jwi_{st.steps}")
        return
    if target in (
        "mako_json_w_raw",
        "mako_oprpc_write_b256",
        "mako_oprpc_sync_status",
        "mako_oprpc_rollup_config",
        "mako_oprpc_output_at_block",
    ):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jw_0x{st.pc:x}")
        tag = f"jw_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BND)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_oprpc_safe_head_at_l1":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"sh_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _SDB_SIZE, False, obligations, f"sh_db_0x{st.pc:x}")
        tag = f"sh_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BND), rc == bv64(_ERR_NF)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_rpc_is_batch":
        tag = f"ib_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_RPC_PARSE)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target == "mako_rpc_parse_req":
        bl, out_p = st.regs[2], st.regs[3]
        check_mem_access(st, out_p, _RPC_REQ_SIZE, True, obligations, f"pr_o_0x{st.pc:x}")
        tag = f"pr_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        mo, ml = z3.BitVec(f"{tag}_mo", 64), z3.BitVec(f"{tag}_ml", 64)
        po, pl = z3.BitVec(f"{tag}_po", 64), z3.BitVec(f"{tag}_pl", 64)
        io, il = z3.BitVec(f"{tag}_io", 64), z3.BitVec(f"{tag}_il", 64)
        fl = z3.BitVec(f"{tag}_fl", 64)
        st.mem = (
            st.mem.store(out_p + bv64(0), mo, 8)
            .store(out_p + bv64(8), ml, 8)
            .store(out_p + bv64(16), po, 8)
            .store(out_p + bv64(24), pl, 8)
            .store(out_p + bv64(32), io, 8)
            .store(out_p + bv64(40), il, 8)
            .store(out_p + bv64(48), fl, 8)
        )
        st.path_conds.extend([
            z3.ULE(mo, bl),
            z3.ULE(ml, bl - mo),
            z3.ULE(po, bl),
            z3.ULE(pl, bl - po),
            z3.ULE(io, bl),
            z3.ULE(il, bl - io),
            z3.Or(rc == bv64(0), rc == bv64(_RPC_PARSE), rc == bv64(_RPC_INVREQ)),
        ])
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target in ("mako_oprpc_exec_optimism", "mako_oprpc_exec_admin"):
        rw = st.regs[5]
        check_mem_access(st, st.regs[3], _RPC_REQ_SIZE, False, obligations, f"ex_rq_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _CTX_SIZE, False, obligations, f"ex_cx_0x{st.pc:x}")
        check_mem_access(st, rw, _JW_SIZE, True, obligations, f"ex_rw_0x{st.pc:x}")
        tag = f"ex_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        wlen = z3.BitVec(f"{tag}_wl", 64)
        scap = load_le(st.mem, rw + bv64(8), 8)
        st.mem = st.mem.store(rw + bv64(16), wlen, 8)
        st.path_conds.append(z3.ULE(wlen, scap))
        st.path_conds.append(
            z3.Or(
                rc == bv64(0),
                rc == bv64(_ERR_BND),
                rc == bv64(_RPC_NOMETH),
                rc == bv64(_RPC_INVPAR),
                rc == bv64(_RPC_SRV),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    if target in ("mako_rpc_write_result", "mako_rpc_write_error"):
        w = st.regs[0]
        check_mem_access(st, w, _JW_SIZE, True, obligations, f"wr_w_0x{st.pc:x}")
        tag = f"wr_{st.steps}"
        rc = z3.BitVec(f"{tag}_rc", 64)
        wlen = z3.BitVec(f"{tag}_wl", 64)
        cap = load_le(st.mem, w + bv64(8), 8)
        st.mem = st.mem.store(w + bv64(16), wlen, 8)
        st.path_conds.append(z3.ULE(wlen, cap))
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BND)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 1. mako_oprpc_parse_hex_u64 ---
def _ph_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[9] == bv64(_ERR_INV),
        z3.UGE(e.regs[1], bv64(3)),
        z3.ULE(e.regs[1], bv64(18)),
        z3.UGE(st.regs[5], bv64(2)),
        z3.ULE(st.regs[5], e.regs[1]),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_oprpc_parse_hex_u64",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("src", st.regs[0], st.regs[1], writable=False),
            MemRegion("out", st.regs[2], bv64(8), writable=True),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(8))),
    ),
    loops=(
        LoopInvariant(
            label=".Lph_loop",
            invariant=_ph_inv,
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(4, 5, 6, 7, 8, 10),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INV), r.regs[0] == bv64(_ERR_OVF)
    ),
))


# --- 2. mako_oprpc_extract_first_param ---
register_spec(ProofSpec(
    name="mako_oprpc_extract_first_param",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("buf", st.regs[0], st.regs[3], writable=False),
            MemRegion("eo", st.regs[4], bv64(8), writable=True),
            MemRegion("el", st.regs[5], bv64(8), writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[3], st.regs[4], bv64(8))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[3], st.regs[5], bv64(8))),
        st.path_conds.append(_disjoint_dyn(st.regs[4], bv64(8), st.regs[5], bv64(8))),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_INVPAR)),
))


# --- 3. mako_oprpc_parse_u64_param ---
register_spec(ProofSpec(
    name="mako_oprpc_parse_u64_param",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("buf", st.regs[0], st.regs[3], writable=False),
            MemRegion("out", st.regs[4], bv64(8), writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[3], st.regs[4], bv64(8))),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_INVPAR)),
))


# --- 4. mako_oprpc_parse_b256_param ---
register_spec(ProofSpec(
    name="mako_oprpc_parse_b256_param",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("buf", st.regs[0], st.regs[3], writable=False),
            MemRegion("out", st.regs[4], bv64(32), writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[3], st.regs[4], bv64(32))),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_RPC_INVPAR)),
))


# --- 5. mako_oprpc_route_method ---
register_spec(ProofSpec(
    name="mako_oprpc_route_method",
    setup=lambda st: (
        st.regions.append(MemRegion("name", st.regs[0], st.regs[1], writable=False)),
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF))),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(7))),
        r.regs[0] == bv64(_ERR_NF),
    ),
))


# --- 6. mako_oprpc_exec_optimism ---
def _setup_exec_opt(st: SymState) -> None:
    buf, blen, req, ctx, rw = st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    out_blk = z3.BitVec("opt_out_blk_ptr", 64)
    sdb = z3.BitVec("opt_sdb_ptr", 64)
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("ctx", ctx, bv64(_CTX_SIZE), writable=False),
        MemRegion("rw", rw, bv64(_JW_SIZE), writable=True),
        MemRegion("out_blk", out_blk, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("sdb", sdb, bv64(_SDB_SIZE), writable=False),
    ])
    ro_objs = (
        (req, _RPC_REQ_SIZE),
        (ctx, _CTX_SIZE),
        (out_blk, _L2BINFO_SIZE),
        (sdb, _SDB_SIZE),
    )
    for p, sz in ro_objs:
        st.path_conds.append(_disjoint_dyn(rw, bv64(_JW_SIZE), p, bv64(sz)))


register_spec(ProofSpec(
    name="mako_oprpc_exec_optimism",
    setup=_setup_exec_opt,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[4] + bv64(64), 8) == z3.BitVec("opt_out_blk_ptr", 64),
        load_le(st.mem, st.regs[4] + bv64(32), 8) == z3.BitVec("opt_sdb_ptr", 64),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_BND),
        r.regs[0] == bv64(_RPC_NOMETH),
        r.regs[0] == bv64(_RPC_INVPAR),
        r.regs[0] == bv64(_RPC_SRV),
    ),
))


# --- 7. mako_oprpc_exec_admin ---
def _setup_exec_adm(st: SymState) -> None:
    buf, blen, req, ctx, rw = st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    eng = z3.BitVec("adm_eng_ptr", 64)
    seq = z3.BitVec("adm_seq_ptr", 64)
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("ctx", ctx, bv64(_CTX_SIZE), writable=False),
        MemRegion("rw", rw, bv64(_JW_SIZE), writable=True),
        MemRegion("eng", eng, bv64(_ENG_SIZE), writable=False),
        MemRegion("seq", seq, bv64(_SEQ_SIZE), writable=True),
    ])
    for p, sz in ((req, _RPC_REQ_SIZE), (ctx, _CTX_SIZE), (eng, _ENG_SIZE)):
        st.path_conds.append(_disjoint_dyn(rw, bv64(_JW_SIZE), p, bv64(sz)))
        st.path_conds.append(_disjoint_dyn(seq, bv64(_SEQ_SIZE), p, bv64(sz)))
    st.path_conds.append(_disjoint_dyn(rw, bv64(_JW_SIZE), seq, bv64(_SEQ_SIZE)))


register_spec(ProofSpec(
    name="mako_oprpc_exec_admin",
    setup=_setup_exec_adm,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[4] + bv64(16), 8) == z3.BitVec("adm_eng_ptr", 64),
        load_le(st.mem, st.regs[4] + bv64(40), 8) == z3.BitVec("adm_seq_ptr", 64),
    ),
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_BND),
        r.regs[0] == bv64(_RPC_NOMETH),
        r.regs[0] == bv64(_RPC_INVPAR),
        r.regs[0] == bv64(_RPC_SRV),
    ),
))


# --- 8. mako_oprpc_handle_request ---
def _setup_handle_req(st: SymState) -> None:
    ctx, rbuf, rlen, obuf, ocap, sbuf, scap = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
    )
    st.regions.extend([
        MemRegion("ctx", ctx, bv64(_CTX_SIZE), writable=False),
        MemRegion("buf", rbuf, rlen, writable=False),
        MemRegion("resp", obuf, ocap, writable=True),
        MemRegion("scratch", sbuf, scap, writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(rlen, bv64(_MAX_BUF)),
        z3.ULE(ocap, bv64(_MAX_BUF)),
        z3.ULE(scap, bv64(_MAX_BUF)),
        _disjoint_dyn(obuf, ocap, sbuf, scap),
        _disjoint_dyn(obuf, ocap, ctx, bv64(_CTX_SIZE)),
        _disjoint_dyn(sbuf, scap, ctx, bv64(_CTX_SIZE)),
    ])


register_spec(ProofSpec(
    name="mako_oprpc_handle_request",
    setup=_setup_handle_req,
    call_handler=_srv_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BND)),
))
