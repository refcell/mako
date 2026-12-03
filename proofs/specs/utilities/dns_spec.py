"""100% formal machine-code proofs for src/utilities/net/dns.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_NOT_FOUND = (1 << 64) - 13
_MAX_NAME = 253
_MAX_PKT = 512
_MAX_ANS = 32
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_dns_is_label_char ---

def _post_lc(e: SymState, r: SymState) -> z3.BoolRef:
    c = e.regs[0]
    ok = z3.Or(
        z3.And(z3.UGE(c, bv64(ord("A"))), z3.ULE(c, bv64(ord("Z")))),
        z3.And(z3.UGE(c, bv64(ord("a"))), z3.ULE(c, bv64(ord("z")))),
        z3.And(z3.UGE(c, bv64(ord("0"))), z3.ULE(c, bv64(ord("9")))),
        c == bv64(ord("-")),
        c == bv64(ord("_")),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_dns_is_label_char", postcond=_post_lc))


# --- 2. mako_dns_encode_name ---

def _setup_en(st: SymState) -> None:
    hsz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_NAME)), st.regs[1], bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], hsz, st.regs[2], st.regs[3]))
    st.regions.extend([
        MemRegion("host", st.regs[0], hsz, writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_dns_encode_name",
    setup=_setup_en,
    loops=(
        LoopInvariant(
            label=".Ldn_en_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.UGE(st.regs[1], bv64(1)),
                z3.ULE(st.regs[1], bv64(_MAX_NAME)),
                z3.ULE(st.regs[1] + bv64(2), e.regs[3]),
                z3.ULE(st.regs[5], st.regs[1]),
                st.regs[7] == st.regs[5] + bv64(1),
                z3.ULE(st.regs[6], st.regs[5]),
                z3.ULE(st.regs[8], bv64(63)),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 10),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(3)),
            z3.ULE(r.regs[0], e.regs[3]),
            z3.ULE(r.regs[0], bv64(_MAX_NAME + 2)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 3. mako_dns_build_query ---

def _setup_bq(st: SymState) -> None:
    hsz = z3.If(z3.ULE(st.regs[4], bv64(_MAX_NAME)), st.regs[4], bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[1], st.regs[3], hsz))
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("host", st.regs[3], hsz, writable=False),
    ])


def _call_bq(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dns_encode_name":
        rc = _fresh("en_rc")
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, bv64(3)), z3.ULE(rc, st.regs[3]), z3.ULE(rc, bv64(255))),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_dns_build_query",
    setup=_setup_bq,
    call_handler=_call_bq,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(19)), z3.ULE(r.regs[0], e.regs[1])),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 4. mako_dns_skip_name ---

register_spec(ProofSpec(
    name="mako_dns_skip_name",
    setup=lambda st: st.regions.append(
        MemRegion("pkt", st.regs[0],
                  z3.If(z3.ULE(st.regs[1], bv64(_MAX_PKT)), st.regs[1], bv64(0)),
                  writable=False)
    ),
    loops=(
        LoopInvariant(
            label=".Ldn_sn_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(e.regs[1], bv64(_MAX_PKT)),
                z3.ULT(e.regs[2], e.regs[1]),
                z3.ULE(st.regs[3], e.regs[1]),
                z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(1)),
                z3.Implies(st.regs[4] == bv64(0), z3.UGE(st.regs[3], e.regs[2])),
                z3.Implies(st.regs[4] == bv64(1),
                           z3.And(z3.UGT(st.regs[5], e.regs[2]), z3.ULE(st.regs[5], e.regs[1]))),
                z3.ULE(st.regs[6], e.regs[1]),
                z3.ULE(st.regs[7], bv64(16)),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[6],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(z3.UGT(r.regs[0], e.regs[2]), z3.ULE(r.regs[0], e.regs[1])),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 5. mako_dns_parse_rr_step ---

def _setup_rr(st: SymState) -> None:
    psz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_PKT)), st.regs[1], bv64(0))
    st.path_conds.extend([
        regions_disjoint(st.regs[0], psz, st.regs[3], 8),
        regions_disjoint(st.regs[0], psz, st.regs[4], 8),
        regions_disjoint(st.regs[0], psz, st.regs[5], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("pkt", st.regs[0], psz, writable=False),
        MemRegion("next_off", st.regs[3], bv64(8), writable=True),
        MemRegion("ipv4_out", st.regs[4], bv64(8), writable=True),
        MemRegion("ttl_out", st.regs[5], bv64(8), writable=True),
    ])


def _call_sn(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dns_skip_name":
        ro = _fresh("sn_ro")
        st.path_conds.append(z3.Or(
            z3.And(z3.UGT(ro, st.regs[2]), z3.ULE(ro, st.regs[1])),
            ro == bv64(_ERR_INVALID),
        ))
        st.regs[0] = ro
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_dns_read_rr_fields",
    setup=_setup_rr,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.UGT(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


def _call_rr_step(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dns_skip_name":
        _call_sn(st, target, _obls)
        return
    if target == "mako_dns_read_rr_fields":
        rc = _fresh("rf_rc")
        nxt = _fresh("rf_nxt")
        ip = _fresh("rf_ip")
        ttl = _fresh("rf_ttl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.UGT(nxt, st.regs[2]),
            z3.ULE(nxt, st.regs[1]),
        ])
        st.mem = store_le(st.mem, st.regs[3], nxt, 8)
        st.mem = store_le(st.mem, st.regs[4], ip, 8)
        st.mem = store_le(st.mem, st.regs[5], ttl, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_dns_parse_rr_step",
    setup=_setup_rr,
    call_handler=_call_rr_step,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.UGT(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 6. mako_dns_parse_hdr ---

def _setup_ph(st: SymState) -> None:
    psz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_PKT)), st.regs[1], bv64(0))
    st.path_conds.extend([
        regions_disjoint(st.regs[0], psz, st.regs[3], 8),
        regions_disjoint(st.regs[0], psz, st.regs[4], 8),
        regions_disjoint(st.regs[0], psz, st.regs[5], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("pkt", st.regs[0], psz, writable=False),
        MemRegion("ancount", st.regs[3], bv64(8), writable=True),
        MemRegion("q_end", st.regs[4], bv64(8), writable=True),
        MemRegion("rcode", st.regs[5], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_dns_parse_hdr",
    setup=_setup_ph,
    call_handler=_call_sn,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), bv64(15)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_dns_parse_response ---

def _setup_pr(st: SymState) -> None:
    psz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_PKT)), st.regs[1], bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], psz, st.regs[3], 32))
    st.regions.extend([
        MemRegion("pkt", st.regs[0], psz, writable=False),
        MemRegion("out", st.regs[3], bv64(32), writable=True),
    ])


def _call_pr(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dns_parse_hdr":
        rc = _fresh("ph_rc")
        an = _fresh("an")
        qe = _fresh("qe")
        rcode = _fresh("rcode")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.ULE(qe, st.regs[1]),
            z3.ULE(rcode, bv64(15)),
        ])
        st.mem = store_le(st.mem, st.regs[3], an, 8)
        st.mem = store_le(st.mem, st.regs[4], qe, 8)
        st.mem = store_le(st.mem, st.regs[5], rcode, 8)
        st.regs[0] = rc
        return
    if target == "mako_dns_parse_rr_step":
        rc = _fresh("rr_rc")
        nxt = _fresh("rr_nxt")
        ip = _fresh("rr_ip")
        ttl = _fresh("rr_ttl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.ULE(nxt, st.regs[1]),
        ])
        st.mem = store_le(st.mem, st.regs[3], nxt, 8)
        st.mem = store_le(st.mem, st.regs[4], ip, 8)
        st.mem = store_le(st.mem, st.regs[5], ttl, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_dns_parse_response",
    setup=_setup_pr,
    call_handler=_call_pr,
    loops=(
        LoopInvariant(
            label=".Ldn_pr_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(112),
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
                st.regs[21] == (e.regs[2] & bv64(0xFFFF)),
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(_MAX_ANS)),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 24),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[3] + bv64(0), 8) == (e.regs[2] & bv64(0xFFFF)),
            load_le(r.mem, e.regs[3] + bv64(8), 8) == bv64(0),
        ),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
