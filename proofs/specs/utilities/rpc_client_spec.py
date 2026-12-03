"""100% formal machine-code proofs for src/utilities/rpc/client.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_NOT_FOUND = (1 << 64) - 13
_MAX_LEN = 1 << 40
_RPC_MAX_BATCH = 64
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1 & 2. mako_rpc_resp_is_ok / mako_rpc_resp_is_err ---

register_spec(ProofSpec(
    name="mako_rpc_resp_is_ok",
    setup=lambda st: st.regions.append(MemRegion("resp", st.regs[0], bv64(64), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            load_le(e.mem, e.regs[0] + bv64(56), 8) == bv64(1), bv64(1), bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_rpc_resp_is_err",
    setup=lambda st: st.regions.append(MemRegion("resp", st.regs[0], bv64(64), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            load_le(e.mem, e.regs[0] + bv64(56), 8) == bv64(2), bv64(1), bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_rpc_resp_id_eq ---

def _setup_ie(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("resp", st.regs[1], bv64(64), writable=False),
        MemRegion("exp_id", st.regs[2], st.regs[3], writable=False),
    ])


def _call_ie(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_json_bytes_eq":
        eq = _fresh("id_eq")
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_resp_id_eq",
    setup=_setup_ie,
    call_handler=_call_ie,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(
            load_le(e.mem, e.regs[1] + bv64(8), 8) != e.regs[3],
            r.regs[0] == bv64(0),
        ),
    ),
))


# --- 4. mako_rpc_resp_id_u64 ---

def _setup_iu(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[1], 64, st.regs[2], 8))
    st.regions.extend([
        MemRegion("resp", st.regs[1], bv64(64), writable=False),
        MemRegion("id_out", st.regs[2], bv64(8), writable=True),
    ])


def _call_iu(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dec_to_u64":
        rc = _fresh("dec_rc")
        val = _fresh("dec_val")
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_OVERFLOW),
        ))
        cur = load_le(st.mem, st.regs[2], 8)
        st.mem = store_le(st.mem, st.regs[2], z3.If(rc == bv64(0), val, cur), 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_resp_id_u64",
    setup=_setup_iu,
    call_handler=_call_iu,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == bv64(0),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
        ),
        z3.Implies(
            load_le(e.mem, e.regs[1] + bv64(8), 8) == bv64(0),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
    ),
))


# --- 5. mako_rpc_parse_err_obj ---

def _setup_pe(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("code_out", st.regs[3], bv64(8), writable=True),
        MemRegion("msg_off", st.regs[4], bv64(8), writable=True),
        MemRegion("msg_len", st.regs[5], bv64(8), writable=True),
    ])


def _call_pe(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_json_obj_get":
        rc = _fresh("og_rc")
        vo = _fresh("og_vo")
        vl = _fresh("og_vl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(z3.ULE(vo, st.regs[2]), z3.ULE(vl, st.regs[2] - vo))),
        ])
        st.mem = store_le(st.mem, st.regs[5], vo, 8)
        st.mem = store_le(st.mem, st.regs[6], vl, 8)
        st.regs[0] = rc
        return
    if target == "mako_dec_to_i64":
        rc = _fresh("i64_rc")
        v = _fresh("i64_v")
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_OVERFLOW),
        ))
        st.mem = store_le(st.mem, st.regs[2], v, 8)
        st.regs[0] = rc
        return
    if target == "mako_json_peek_byte":
        b = _fresh("pb")
        st.path_conds.append(z3.Or(b == bv64(_ERR_INVALID), z3.ULE(b, bv64(255))))
        st.regs[0] = b
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_parse_err_obj",
    setup=_setup_pe,
    call_handler=_call_pe,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2] - load_le(r.mem, e.regs[4], 8)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 6. mako_rpc_parse_resp_body ---

def _setup_pb(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 64),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("out", st.regs[3], bv64(64), writable=True),
    ])


def _call_pb(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_json_obj_get":
        rc = _fresh("og_rc")
        vo = _fresh("og_vo")
        vl = _fresh("og_vl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(z3.ULE(vo, st.regs[2]), z3.ULE(vl, st.regs[2] - vo))),
        ])
        st.mem = store_le(st.mem, st.regs[5], vo, 8)
        st.mem = store_le(st.mem, st.regs[6], vl, 8)
        st.regs[0] = rc
        return
    if target == "mako_rpc_parse_err_obj":
        rc = _fresh("pe_rc")
        code = _fresh("pe_code")
        mo = _fresh("pe_mo")
        ml = _fresh("pe_ml")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(z3.ULE(mo, st.regs[2]), z3.ULE(ml, st.regs[2] - mo))),
        ])
        st.mem = store_le(st.mem, st.regs[3], code, 8)
        st.mem = store_le(st.mem, st.regs[4], mo, 8)
        st.mem = store_le(st.mem, st.regs[5], ml, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_pb(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[3]
    flags = load_le(r.mem, out + bv64(56), 8)
    ro = load_le(r.mem, out + bv64(16), 8)
    rl = load_le(r.mem, out + bv64(24), 8)
    mo = load_le(r.mem, out + bv64(40), 8)
    ml = load_le(r.mem, out + bv64(48), 8)
    return z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.Or(
                z3.And(flags == bv64(1), z3.ULE(ro, e.regs[2]), z3.ULE(rl, e.regs[2] - ro)),
                z3.And(flags == bv64(2), z3.ULE(mo, e.regs[2]), z3.ULE(ml, e.regs[2] - mo)),
            ),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_rpc_parse_resp_body",
    setup=_setup_pb,
    call_handler=_call_pb,
    postcond=_post_pb,
))


# --- 7. mako_rpc_parse_resp ---

def _call_pr(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_json_obj_get":
        rc = _fresh("og_rc")
        vo = _fresh("og_vo")
        vl = _fresh("og_vl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(z3.ULE(vo, st.regs[2]), z3.ULE(vl, st.regs[2] - vo))),
        ])
        st.mem = store_le(st.mem, st.regs[5], vo, 8)
        st.mem = store_le(st.mem, st.regs[6], vl, 8)
        st.regs[0] = rc
        return
    if target == "mako_rpc_check_v2":
        ok = _fresh("v2_ok")
        st.path_conds.append(z3.Or(ok == bv64(0), ok == bv64(1)))
        st.regs[0] = ok
        return
    if target == "mako_rpc_parse_resp_body":
        rc = _fresh("pb_rc")
        fl = _fresh("pb_fl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.Or(fl == bv64(1), fl == bv64(2))),
        ])
        st.mem = store_le(st.mem, st.regs[3] + bv64(56), fl, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_parse_resp",
    setup=_setup_pb,
    call_handler=_call_pr,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGT(load_le(r.mem, e.regs[3] + bv64(8), 8), bv64(0)),
            z3.Or(
                load_le(r.mem, e.regs[3] + bv64(56), 8) == bv64(1),
                load_le(r.mem, e.regs[3] + bv64(56), 8) == bv64(2),
            ),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8. mako_rpc_batch_step ---

def _setup_bs(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[4], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[1], 8, st.regs[5], 64),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[1], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[5], 64),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("pos_io", st.regs[1], bv64(8), writable=True),
        MemRegion("exp_id", st.regs[3], st.regs[4], writable=False),
        MemRegion("out", st.regs[5], bv64(64), writable=True),
    ])


def _call_bs(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_rpc_batch_next":
        rc = _fresh("bn_rc")
        io = _fresh("bn_io")
        il = _fresh("bn_il")
        np = _fresh("bn_np")
        st.path_conds.extend([
            z3.Or(rc == bv64(1), rc == bv64(0), rc == bv64((1 << 64) - 32700)),
            z3.Implies(rc == bv64(1), z3.And(z3.ULE(io, st.regs[2]), z3.ULE(np, st.regs[2]))),
        ])
        st.mem = store_le(st.mem, st.regs[3], io, 8)
        st.mem = store_le(st.mem, st.regs[4], il, 8)
        st.mem = store_le(st.mem, st.regs[5], np, 8)
        st.regs[0] = rc
        return
    if target == "mako_rpc_parse_resp":
        rc = _fresh("pr_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_rpc_resp_id_eq":
        eq = _fresh("ie")
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_batch_step",
    setup=_setup_bs,
    call_handler=_call_bs,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 9. mako_rpc_batch_find_id ---

def _setup_bf(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[4], 64),
        regions_disjoint(st.regs[2], st.regs[3], st.regs[4], 64),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("exp_id", st.regs[2], st.regs[3], writable=False),
        MemRegion("out", st.regs[4], bv64(64), writable=True),
    ])


def _call_bf(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_json_skip_ws":
        p = _fresh("sw_p")
        st.path_conds.append(z3.ULE(p, st.regs[2]))
        st.regs[0] = p
        return
    if target == "mako_json_peek_byte":
        b = _fresh("pb")
        st.path_conds.append(z3.Or(b == bv64(_ERR_INVALID), z3.ULE(b, bv64(255))))
        st.regs[0] = b
        return
    if target == "mako_rpc_batch_step":
        rc = _fresh("bs_rc")
        np = _fresh("bs_np")
        st.path_conds.extend([
            z3.Or(
                rc == bv64(0), rc == bv64(1),
                rc == bv64(2), rc == bv64(_ERR_INVALID),
            ),
            z3.ULE(np, st.regs[2]),
        ])
        st.mem = store_le(st.mem, st.regs[1], np, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rpc_batch_find_id",
    setup=_setup_bf,
    call_handler=_call_bf,
    loops=(
        LoopInvariant(
            label=".Lrc_bf_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(80),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], bv64(_RPC_MAX_BATCH)),
            ),
            variant=lambda e, st: bv64(_RPC_MAX_BATCH) - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 24),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
