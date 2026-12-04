"""Formal Z3 specifications for src/utilities/http/pool.S (15 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14

_MAX_HDR = 8192
_POOL_SLOTS = 16
_MAX_TTL_NS = 86400_000_000_000
_SLOT_EMPTY = 0
_SLOT_IDLE = 1
_SLOT_IN_USE = 2

_CONN_UNSPEC = 0
_CONN_CLOSE = 1
_CONN_KA = 2

_KA_CLOSE = 0
_KA_KEEP = 1

_PS_STATE = 0
_PS_HOST_KEY = 8
_PS_FD = 16
_PS_LAST_USED = 24
_PS_REQ_COUNT = 32
_PS_GEN = 40
_PS_SIZE = 48

_P_TTL = 0
_P_MAX_REQS = 8
_P_NEXT_GEN = 16
_P_IDLE_CNT = 24
_P_INUSE_CNT = 32
_P_HITS = 40
_P_MISSES = 48
_P_EVICTIONS = 56
_P_TABLE = 64
_P_SIZE = 832

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000
_B4 = 0x5000_0000
_B5 = 0x6000_0000


def _call_stub(st, target, obs):
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_http_pool_next_tok":
        ln = st.regs[1]
        pos = st.regs[2]
        s_out = st.regs[3]
        e_out = st.regs[4]
        obs.append(("next_tok_bounds", z3.Implies(pcond, z3.ULT(pos, ln))))
        n_pos = z3.BitVec(f"nt_next_{len(obs)}", 64)
        t_s = z3.BitVec(f"nt_s_{len(obs)}", 64)
        t_e = z3.BitVec(f"nt_e_{len(obs)}", 64)
        st.path_conds.append(
            z3.And(
                z3.UGT(n_pos, pos),
                z3.ULE(n_pos, ln),
                z3.ULE(pos, t_s),
                z3.ULE(t_s, t_e),
                z3.ULE(t_e, n_pos),
            )
        )
        st.mem = store_le(st.mem, s_out, t_s, 8)
        st.mem = store_le(st.mem, e_out, t_e, 8)
        clobber_caller_saved(st, f"nt_{len(obs)}")
        st.regs[0] = n_pos
        return True
    if target == "mako_http_pool_tok_eq_ci":
        clobber_caller_saved(st, f"teq_{len(obs)}")
        r = z3.BitVec(f"teq_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, f"clk_{len(obs)}")
        st.regs[0] = z3.BitVec(f"clk_ns_{len(obs)}", 64)
        return True
    if target == "mako_http_pool_acquire":
        clobber_caller_saved(st, f"acq_{len(obs)}")
        r = z3.BitVec(f"acq_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_NOT_FOUND)))
        st.regs[0] = r
        return True
    if target == "mako_http_pool_release":
        clobber_caller_saved(st, f"rel_{len(obs)}")
        r = z3.BitVec(f"rel_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_INVALID)))
        st.regs[0] = r
        return True
    if target == "mako_http_pool_evict_expired":
        clobber_caller_saved(st, f"ev_{len(obs)}")
        r = z3.BitVec(f"ev_r_{len(obs)}", 64)
        st.path_conds.append(z3.ULE(r, bv64(_POOL_SLOTS)))
        st.regs[0] = r
        return True
    return False


# 1. mako_http_pool_host_key(host, host_len, port)
register_spec(
    ProofSpec(
        name="mako_http_pool_host_key",
        setup=lambda st: st.regions.append(MemRegion("host", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(256)),
        ),
        postcond=lambda e, r: z3.BoolVal(True),
        loops=(
            LoopInvariant(
                label=".Lhpk_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[4], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[4],
            ),
        ),
    )
)


# 2. mako_http_pool_tok_eq_ci(a, alen, b, blen)
register_spec(
    ProofSpec(
        name="mako_http_pool_tok_eq_ci",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("b", bv64(_B1), st.regs[3], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_MAX_HDR)),
            z3.ULE(st.regs[3], bv64(_MAX_HDR)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(e.regs[1] != e.regs[3], r.regs[0] == bv64(0)),
        ),
        loops=(
            LoopInvariant(
                label=".Lhpe_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    e.regs[1] == e.regs[3],
                    z3.ULE(st.regs[4], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[4],
            ),
        ),
    )
)


# 3. mako_http_pool_next_tok(buf, len, pos, s_out, e_out)
register_spec(
    ProofSpec(
        name="mako_http_pool_next_tok",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("s_out", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("e_out", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            st.regs[4] == bv64(_B2),
            z3.ULE(st.regs[1], bv64(_MAX_HDR)),
            z3.ULT(st.regs[2], st.regs[1]),
        ),
        postcond=lambda e, r: z3.And(
            z3.UGT(r.regs[0], e.regs[2]),
            z3.ULE(r.regs[0], e.regs[1]),
            z3.ULE(e.regs[2], load_le(r.mem, e.regs[3], 8)),
            z3.ULE(load_le(r.mem, e.regs[3], 8), load_le(r.mem, e.regs[4], 8)),
            z3.ULE(load_le(r.mem, e.regs[4], 8), r.regs[0]),
        ),
        loops=(
            LoopInvariant(
                label=".Lhnt_skip_lead",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULE(e.regs[2], st.regs[5]),
                    z3.ULE(st.regs[5], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[5],
            ),
            LoopInvariant(
                label=".Lhnt_body",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULE(e.regs[2], st.regs[7]),
                    z3.ULE(st.regs[7], st.regs[8]),
                    z3.ULE(st.regs[8], st.regs[5]),
                    z3.ULE(st.regs[5], e.regs[1]),
                    z3.Implies(st.regs[5] == e.regs[2], z3.ULT(st.regs[5], e.regs[1])),
                    z3.Or(z3.UGT(st.regs[5], e.regs[2]), st.regs[5] == st.regs[7]),
                    z3.Implies(st.regs[5] == st.regs[7], z3.ULT(st.regs[5], e.regs[1])),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[5],
            ),
        ),
    )
)


# 4. mako_http_pool_parse_conn_hdr(val, len)
register_spec(
    ProofSpec(
        name="mako_http_pool_parse_conn_hdr",
        setup=lambda st: st.regions.append(MemRegion("val", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], bv64(_MAX_HDR + 64)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_CONN_UNSPEC),
                r.regs[0] == bv64(_CONN_CLOSE),
                r.regs[0] == bv64(_CONN_KA),
            ),
            z3.Implies(z3.UGT(e.regs[1], bv64(_MAX_HDR)), r.regs[0] == bv64(_CONN_CLOSE)),
        ),
        call_handler=_call_stub,
        loops=(
            LoopInvariant(
                label=".Lhpc_loop",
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
                    z3.ULE(e.regs[1], bv64(_MAX_HDR)),
                    z3.ULE(st.regs[21], e.regs[1]),
                    z3.Or(
                        st.regs[22] == bv64(_CONN_UNSPEC),
                        st.regs[22] == bv64(_CONN_KA),
                    ),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[21],
                havoc_sp=True,
            ),
        ),
    )
)


# 5. mako_http_pool_negotiate_ka(is_http11, req_conn, resp_conn, status, body_framed)
def _post_negotiate_ka(e, r):
    is11, req_c, resp_c, status, framed = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
    )
    bad_status = z3.Or(
        z3.ULT(status, bv64(200)),
        status == bv64(400),
        status == bv64(408),
        status == bv64(413),
        status == bv64(431),
        status == bv64(503),
    )
    either_close = z3.Or(req_c == bv64(_CONN_CLOSE), resp_c == bv64(_CONN_CLOSE))
    v10_ok = z3.And(req_c == bv64(_CONN_KA), resp_c == bv64(_CONN_KA))
    keep = z3.And(
        framed != bv64(0),
        z3.Not(bad_status),
        z3.Not(either_close),
        z3.Or(is11 != bv64(0), v10_ok),
    )
    return r.regs[0] == z3.If(keep, bv64(_KA_KEEP), bv64(_KA_CLOSE))


register_spec(
    ProofSpec(
        name="mako_http_pool_negotiate_ka",
        postcond=_post_negotiate_ka,
    )
)


# 6. mako_http_pool_init(pool, idle_ttl_ns, max_reqs)
register_spec(
    ProofSpec(
        name="mako_http_pool_init",
        setup=lambda st: st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.If(
            z3.UGT(e.regs[1], bv64(_MAX_TTL_NS)),
            r.regs[0] == bv64(_ERR_INVALID),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[0] + bv64(_P_TTL), 8) == e.regs[1],
                load_le(r.mem, e.regs[0] + bv64(_P_MAX_REQS), 8) == e.regs[2],
                load_le(r.mem, e.regs[0] + bv64(_P_NEXT_GEN), 8) == bv64(1),
                load_le(r.mem, e.regs[0] + bv64(_P_IDLE_CNT), 8) == bv64(0),
                load_le(r.mem, e.regs[0] + bv64(_P_INUSE_CNT), 8) == bv64(0),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lhpi_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], bv64(_MAX_TTL_NS)),
                    z3.ULE(st.regs[6], bv64(_POOL_SLOTS)),
                    st.regs[5] == e.regs[0] + bv64(_P_TABLE) + st.regs[6] * bv64(_PS_SIZE),
                    st.regs[7] == bv64((1 << 64) - 1),
                    load_le(st.mem, e.regs[0] + bv64(_P_TTL), 8) == e.regs[1],
                    load_le(st.mem, e.regs[0] + bv64(_P_MAX_REQS), 8) == e.regs[2],
                    load_le(st.mem, e.regs[0] + bv64(_P_NEXT_GEN), 8) == bv64(1),
                    load_le(st.mem, e.regs[0] + bv64(_P_IDLE_CNT), 8) == bv64(0),
                    load_le(st.mem, e.regs[0] + bv64(_P_INUSE_CNT), 8) == bv64(0),
                ),
                variant=lambda e, st: bv64(_POOL_SLOTS) - st.regs[6],
            ),
        ),
    )
)


# 7. mako_http_pool_slot_expired(pool, slot, now_ns)
def _post_slot_expired(e, r):
    ttl = load_le(e.mem, e.regs[0] + bv64(_P_TTL), 8)
    max_r = load_le(e.mem, e.regs[0] + bv64(_P_MAX_REQS), 8)
    last_u = load_le(e.mem, e.regs[1] + bv64(_PS_LAST_USED), 8)
    req_c = load_le(e.mem, e.regs[1] + bv64(_PS_REQ_COUNT), 8)
    now = e.regs[2]
    req_exp = z3.And(max_r != bv64(0), z3.UGE(req_c, max_r))
    ttl_exp = z3.And(ttl != bv64(0), z3.UGE(now, last_u), z3.UGE(now - last_u, ttl))
    return r.regs[0] == z3.If(z3.Or(req_exp, ttl_exp), bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_http_pool_slot_expired",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), False)),
            st.regions.append(MemRegion("slot", bv64(_B1), bv64(_PS_SIZE), False)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=_post_slot_expired,
    )
)


# 8. mako_http_pool_evict_expired(pool, now_ns, closed_fds_out, closed_cap)
register_spec(
    ProofSpec(
        name="mako_http_pool_evict_expired",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("closed", bv64(_B1), st.regs[3] * bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(64)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_POOL_SLOTS)),
        loops=(
            LoopInvariant(
                label=".Lhev_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[7], bv64(_POOL_SLOTS)),
                    z3.ULE(st.regs[8], st.regs[7]),
                    st.regs[6] == e.regs[0] + bv64(_P_TABLE) + st.regs[7] * bv64(_PS_SIZE),
                    st.regs[14] == bv64((1 << 64) - 1),
                ),
                variant=lambda e, st: bv64(_POOL_SLOTS) - st.regs[7],
            ),
        ),
    )
)


# 9. mako_http_pool_acquire(pool, host_key, now_ns, slot_idx_out, fd_out, gen_out)
register_spec(
    ProofSpec(
        name="mako_http_pool_acquire",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("idx_out", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("fd_out", bv64(_B2), bv64(8), True)),
            st.regions.append(MemRegion("gen_out", bv64(_B3), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            st.regs[4] == bv64(_B2),
            st.regs[5] == bv64(_B3),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_NOT_FOUND)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULT(load_le(r.mem, e.regs[3], 8), bv64(_POOL_SLOTS)),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lhpa_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    st.regs[5] == e.regs[5],
                    z3.ULE(st.regs[9], bv64(_POOL_SLOTS)),
                    st.regs[8] == e.regs[0] + bv64(_P_TABLE) + st.regs[9] * bv64(_PS_SIZE),
                    z3.Or(
                        st.regs[10] == bv64(_POOL_SLOTS),
                        z3.ULT(st.regs[10], st.regs[9]),
                    ),
                ),
                variant=lambda e, st: bv64(_POOL_SLOTS) - st.regs[9],
            ),
        ),
    )
)


# 10. mako_http_pool_insert_inuse(pool, host_key, fd, now_ns, idx_out, gen_out, ev_out)
register_spec(
    ProofSpec(
        name="mako_http_pool_insert_inuse",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("idx_out", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("gen_out", bv64(_B2), bv64(8), True)),
            st.regions.append(MemRegion("ev_out", bv64(_B3), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[4] == bv64(_B1),
            st.regs[5] == bv64(_B2),
            st.regs[6] == bv64(_B3),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_FULL),
            ),
            z3.Implies(e.regs[2] < 0, r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULT(load_le(r.mem, e.regs[4], 8), bv64(_POOL_SLOTS)),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lhpn_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    st.regs[5] == e.regs[5],
                    st.regs[6] == e.regs[6],
                    z3.Not(e.regs[2] < 0),
                    z3.ULE(st.regs[8], bv64(_POOL_SLOTS)),
                    st.regs[7] == e.regs[0] + bv64(_P_TABLE) + st.regs[8] * bv64(_PS_SIZE),
                    z3.Or(
                        st.regs[9] == bv64(_POOL_SLOTS),
                        z3.ULT(st.regs[9], st.regs[8]),
                    ),
                    z3.Or(
                        st.regs[10] == bv64(_POOL_SLOTS),
                        z3.ULT(st.regs[10], st.regs[8]),
                    ),
                ),
                variant=lambda e, st: bv64(_POOL_SLOTS) - st.regs[8],
            ),
        ),
    )
)


# 11. mako_http_pool_release(pool, slot_idx, gen, keep_alive, now_ns, close_fd_out)
def _post_release(e, r):
    pool, idx, gen = e.regs[0], e.regs[1], e.regs[2]
    slot = pool + bv64(_P_TABLE) + idx * bv64(_PS_SIZE)
    valid = z3.And(
        z3.ULT(idx, bv64(_POOL_SLOTS)),
        load_le(e.mem, slot + bv64(_PS_STATE), 8) == bv64(_SLOT_IN_USE),
        load_le(e.mem, slot + bv64(_PS_GEN), 8) == gen,
    )
    return z3.If(
        valid,
        r.regs[0] == bv64(_OK),
        z3.And(
            r.regs[0] == bv64(_ERR_INVALID),
            load_le(r.mem, e.regs[5], 8) == bv64((1 << 64) - 1),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_http_pool_release",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("close_out", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[5] == bv64(_B1)),
        postcond=_post_release,
    )
)


# 12. mako_http_pool_close_all(pool, closed_fds_out, closed_cap)
register_spec(
    ProofSpec(
        name="mako_http_pool_close_all",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("closed", bv64(_B1), st.regs[2] * bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(64)),
        ),
        postcond=lambda e, r: z3.And(
            z3.ULE(r.regs[0], bv64(_POOL_SLOTS)),
            load_le(r.mem, e.regs[0] + bv64(_P_IDLE_CNT), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_P_INUSE_CNT), 8) == bv64(0),
        ),
        loops=(
            LoopInvariant(
                label=".Lhca_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[4], bv64(_POOL_SLOTS)),
                    z3.ULE(st.regs[5], st.regs[4]),
                    st.regs[3] == e.regs[0] + bv64(_P_TABLE) + st.regs[4] * bv64(_PS_SIZE),
                    st.regs[6] == bv64((1 << 64) - 1),
                ),
                variant=lambda e, st: bv64(_POOL_SLOTS) - st.regs[4],
            ),
        ),
    )
)


# 13. mako_http_pool_acquire_vt(pool, vt, host_key, slot_idx_out, fd_out, gen_out)
register_spec(
    ProofSpec(
        name="mako_http_pool_acquire_vt",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B1), bv64(64), False)),
            st.regions.append(MemRegion("idx_out", bv64(_B2), bv64(8), True)),
            st.regions.append(MemRegion("fd_out", bv64(_B3), bv64(8), True)),
            st.regions.append(MemRegion("gen_out", bv64(_B4), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            st.regs[5] == bv64(_B4),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_NOT_FOUND)),
        call_handler=_call_stub,
    )
)


# 14. mako_http_pool_release_vt(pool, vt, slot_idx, gen, keep_alive, close_fd_out)
register_spec(
    ProofSpec(
        name="mako_http_pool_release_vt",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B1), bv64(64), False)),
            st.regions.append(MemRegion("close_out", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[5] == bv64(_B2),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        call_handler=_call_stub,
    )
)


# 15. mako_http_pool_evict_vt(pool, vt, closed_fds_out, closed_cap)
register_spec(
    ProofSpec(
        name="mako_http_pool_evict_vt",
        setup=lambda st: (
            st.regions.append(MemRegion("pool", bv64(_B0), bv64(_P_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B1), bv64(64), False)),
            st.regions.append(MemRegion("closed", bv64(_B2), st.regs[3] * bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            z3.ULE(st.regs[3], bv64(64)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_POOL_SLOTS)),
        call_handler=_call_stub,
    )
)
