"""Formal Z3 specifications for src/utilities/http/router.S (16 functions)."""
from __future__ import annotations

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

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_FULL = -14

ROUTER_MAX_ROUTES = 32
ROUTER_MAX_PATH = 2048
ROUTER_MAX_PARAMS = 4
ROUTER_M_ALL = 15
ROUTER_RES_MATCH = 0
ROUTER_RES_404 = 404
ROUTER_RES_405 = 405
ROUTE_ENTRY_SIZE = 48
ROUTER_SIZE = 1552
RMATCH_SIZE = 112

B0 = 0x50000000
B1 = 0x60000000
B2 = 0x70000000
B3 = 0x80000000
B4 = 0x90000000


def _stub(st, target, obs):
    tag = f"{target}_{st.pc:x}_{len(obs)}"
    if target == "mako_bufio_copy":
        clobber_caller_saved(st, tag)
        return True
    if target in (
        "mako_msel_bytes_eq",
        "mako_rtr_match_exact",
        "mako_rtr_match_prefix",
        "mako_gzip_accepts_gzip",
    ):
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"b_{tag}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return True
    if target == "mako_rtr_method_bit":
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"mb_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                b == bv64(0),
                b == bv64(1),
                b == bv64(2),
                b == bv64(4),
                b == bv64(8),
            )
        )
        st.regs[0] = b
        return True
    if target == "mako_rtr_strip_query":
        ln = st.regs[1]
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"sq_{tag}", 64)
        st.path_conds.append(z3.ULE(r, ln))
        st.regs[0] = r
        return True
    if target == "mako_rtr_peek_seg_byte":
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"pb_{tag}", 64)
        st.path_conds.append(z3.ULE(b, bv64(255)))
        st.regs[0] = b
        return True
    if target == "mako_rtr_next_seg":
        ln = st.regs[1]
        pos = st.regs[2]
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"ns_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(r, pos), z3.ULE(r, ln)))
        st.regs[0] = r
        return True
    if target in ("mako_rtr_match_param", "mako_rtr_match_entry", "mako_rtr_match_seg"):
        np_out = (
            st.regs[5] if target in ("mako_rtr_match_param", "mako_rtr_match_seg") else st.regs[4]
        )
        clobber_caller_saved(st, tag)
        b = z3.BitVec(f"mp_{tag}", 64)
        npv = z3.BitVec(f"np_{tag}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.path_conds.append(z3.ULE(npv, bv64(ROUTER_MAX_PARAMS)))
        st.mem = store_le(st.mem, np_out, npv, 8)
        st.regs[0] = b
        return True
    if target == "mako_rtr_append_tok":
        cap = st.regs[1]
        pos = st.regs[2]
        tlen = st.regs[4]
        cond = st.regs[5]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"at_{tag}", 64)
        extra = z3.If(z3.UGT(pos, bv64(7)), bv64(2), bv64(0))
        want = z3.If(cond == bv64(0), pos, pos + tlen + extra)
        st.path_conds.append(
            z3.Or(
                z3.And(rc == want, z3.ULE(rc, cap), z3.ULE(rc, bv64(64))),
                z3.And(cond != bv64(0), rc == bv64(MAKO_ERR_BOUNDS)),
            )
        )
        st.regs[0] = rc
        return True
    if target == "mako_rtr_write_allow":
        cap = st.regs[2]
        clobber_caller_saved(st, tag)
        rc = z3.BitVec(f"wa_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rc, bv64(12)), z3.ULE(rc, bv64(33)), z3.ULE(rc, cap)),
                rc == bv64(MAKO_ERR_INVALID),
                rc == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = rc
        return True
    return False


# 1. mako_rtr_method_bit
register_spec(
    ProofSpec(
        name="mako_rtr_method_bit",
        postcond=lambda e, r: z3.Or(
            z3.And(e.regs[0] == bv64(1), r.regs[0] == bv64(1)),
            z3.And(e.regs[0] == bv64(2), r.regs[0] == bv64(2)),
            z3.And(e.regs[0] == bv64(3), r.regs[0] == bv64(4)),
            z3.And(e.regs[0] == bv64(4), r.regs[0] == bv64(8)),
            z3.And(
                z3.Or(z3.ULT(e.regs[0], bv64(1)), z3.UGT(e.regs[0], bv64(4))),
                r.regs[0] == bv64(0),
            ),
        ),
    )
)

# 2. mako_rtr_strip_query
register_spec(
    ProofSpec(
        name="mako_rtr_strip_query",
        setup=lambda s: s.regions.append(
            MemRegion("path", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), z3.ULE(s.regs[1], bv64(ROUTER_MAX_PATH))
        ),
        loops=(
            LoopInvariant(
                label=".Lrsq_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[2], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(ROUTER_MAX_PATH)),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            ),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[1]),
    )
)

# 3. mako_rtr_match_exact
register_spec(
    ProofSpec(
        name="mako_rtr_match_exact",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("pat", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("path", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            z3.ULE(s.regs[1], bv64(ROUTER_MAX_PATH)),
            z3.ULE(s.regs[3], bv64(ROUTER_MAX_PATH)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)

# 4. mako_rtr_match_prefix
register_spec(
    ProofSpec(
        name="mako_rtr_match_prefix",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("pat", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("path", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            z3.ULE(s.regs[1], bv64(ROUTER_MAX_PATH)),
            z3.ULE(s.regs[3], bv64(ROUTER_MAX_PATH)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)

# 5. mako_rtr_next_seg
register_spec(
    ProofSpec(
        name="mako_rtr_next_seg",
        setup=lambda s: s.regions.append(
            MemRegion("s", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            z3.ULE(s.regs[1], bv64(ROUTER_MAX_PATH)),
            z3.ULE(s.regs[2], s.regs[1]),
        ),
        loops=(
            LoopInvariant(
                label=".Lrns_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.UGE(st.regs[2], e.regs[2]),
                    z3.ULE(st.regs[2], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(ROUTER_MAX_PATH)),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            ),
        ),
        postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], e.regs[2]), z3.ULE(r.regs[0], e.regs[1])),
    )
)

# 6. mako_rtr_peek_seg_byte
register_spec(
    ProofSpec(
        name="mako_rtr_peek_seg_byte",
        setup=lambda s: s.regions.append(
            MemRegion("s", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False)
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), z3.ULT(s.regs[1], bv64(ROUTER_MAX_PATH))
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(255)),
    )
)

# 7a. mako_rtr_match_seg
register_spec(
    ProofSpec(
        name="mako_rtr_match_seg",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("pseg", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("qseg", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("params", bv64(B2), bv64(64), writable=True),
                MemRegion("nparams", bv64(B3), bv64(8), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            s.regs[4] == bv64(B2),
            s.regs[5] == bv64(B3),
            z3.ULE(s.regs[1], bv64(ROUTER_MAX_PATH)),
            z3.ULE(s.regs[3], bv64(ROUTER_MAX_PATH)),
            z3.ULE(load_le(s.mem, bv64(B3), 8), bv64(ROUTER_MAX_PARAMS)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULE(load_le(r.mem, bv64(B3), 8), bv64(ROUTER_MAX_PARAMS)),
        ),
    )
)

# 7b. mako_rtr_match_param
register_spec(
    ProofSpec(
        name="mako_rtr_match_param",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("pat", bv64(B0), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("path", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("params", bv64(B2), bv64(64), writable=True),
                MemRegion("nparams", bv64(B3), bv64(8), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            s.regs[4] == bv64(B2),
            s.regs[5] == bv64(B3),
        ),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lrmpm_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(112),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    st.regs[23] == e.regs[4],
                    st.regs[24] == e.regs[5],
                    z3.ULE(st.regs[25], e.regs[1]),
                    z3.ULE(st.regs[26], e.regs[3]),
                    z3.ULE(e.regs[1], bv64(ROUTER_MAX_PATH)),
                    z3.ULE(e.regs[3], bv64(ROUTER_MAX_PATH)),
                    z3.ULE(load_le(st.mem, st.sp + bv64(96), 8), bv64(ROUTER_MAX_PARAMS)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                    load_le(st.mem, st.sp + bv64(80), 8) == e.regs[27],
                    load_le(st.mem, st.sp + bv64(88), 8) == e.regs[28],
                ),
                variant=lambda e, st: (e.regs[1] - st.regs[25]) + (e.regs[3] - st.regs[26]),
            ),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(
                r.regs[0] == bv64(1),
                z3.ULE(load_le(r.mem, e.regs[5], 8), bv64(ROUTER_MAX_PARAMS)),
            ),
        ),
    )
)

# 8. mako_rtr_init
register_spec(
    ProofSpec(
        name="mako_rtr_init",
        setup=lambda s: s.regions.append(
            MemRegion("rtr", bv64(B0), bv64(ROUTER_SIZE), writable=True)
        ),
        precond=lambda s: s.regs[0] == bv64(B0),
        postcond=lambda e, r: load_le(r.mem, bv64(B0), 8) == bv64(0),
    )
)

# 9. mako_rtr_add
register_spec(
    ProofSpec(
        name="mako_rtr_add",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("rtr", bv64(B0), bv64(ROUTER_SIZE), writable=True),
                MemRegion("entry", bv64(B1), bv64(ROUTE_ENTRY_SIZE), writable=False),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[1] == bv64(B1),
            z3.ULE(load_le(s.mem, bv64(B0), 8), bv64(ROUTER_MAX_ROUTES)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(MAKO_OK),
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                r.regs[0] == bv64(MAKO_ERR_FULL),
            ),
            z3.ULE(load_le(r.mem, bv64(B0), 8), bv64(ROUTER_MAX_ROUTES)),
        ),
    )
)

# 10. mako_rtr_match_entry
register_spec(
    ProofSpec(
        name="mako_rtr_match_entry",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("entry", bv64(B0), bv64(ROUTE_ENTRY_SIZE), writable=False),
                MemRegion("path", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("params", bv64(B2), bv64(64), writable=True),
                MemRegion("nparams", bv64(B3), bv64(8), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[1] == bv64(B1),
            s.regs[3] == bv64(B2),
            s.regs[4] == bv64(B3),
            z3.ULE(s.regs[2], bv64(ROUTER_MAX_PATH)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)

# 11. mako_rtr_match
register_spec(
    ProofSpec(
        name="mako_rtr_match",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("rtr", bv64(B0), bv64(ROUTER_SIZE), writable=False),
                MemRegion("path", bv64(B1), bv64(ROUTER_MAX_PATH), writable=False),
                MemRegion("out", bv64(B2), bv64(RMATCH_SIZE), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0), s.regs[2] == bv64(B1), s.regs[4] == bv64(B2)
        ),
        call_handler=_stub,
        loops=(
            LoopInvariant(
                label=".Lrm_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(112),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[2],
                    st.regs[21] == e.regs[4],
                    z3.ULE(st.regs[22], bv64(ROUTER_MAX_ROUTES)),
                    z3.ULE(st.regs[24], bv64(ROUTER_MAX_PATH)),
                    z3.ULE(st.regs[25], st.regs[22]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                    load_le(st.mem, st.sp + bv64(80), 8) == e.regs[27],
                    load_le(st.mem, st.sp + bv64(88), 8) == e.regs[28],
                ),
                variant=lambda e, st: st.regs[22] - st.regs[25],
            ),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(ROUTER_RES_MATCH),
            r.regs[0] == bv64(ROUTER_RES_404),
            r.regs[0] == bv64(ROUTER_RES_405),
        ),
    )
)

# 12. mako_rtr_append_tok
register_spec(
    ProofSpec(
        name="mako_rtr_append_tok",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("dst", bv64(B0), bv64(64), writable=True),
                MemRegion("tok", bv64(B1), bv64(16), writable=False),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[3] == bv64(B1),
            z3.ULE(s.regs[1], bv64(64)),
            z3.ULE(s.regs[2], s.regs[1]),
            z3.ULE(s.regs[4], bv64(16)),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[1]),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 13. mako_rtr_write_allow
register_spec(
    ProofSpec(
        name="mako_rtr_write_allow",
        setup=lambda s: s.regions.append(MemRegion("dst", bv64(B0), bv64(64), writable=True)),
        precond=lambda s: z3.And(s.regs[1] == bv64(B0), z3.ULE(s.regs[2], bv64(64))),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(12)),
                z3.ULE(r.regs[0], bv64(33)),
                z3.ULE(r.regs[0], e.regs[2]),
            ),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 14. mako_rtr_write_404
register_spec(
    ProofSpec(
        name="mako_rtr_write_404",
        setup=lambda s: s.regions.append(MemRegion("dst", bv64(B0), bv64(256), writable=True)),
        precond=lambda s: z3.And(s.regs[0] == bv64(B0), z3.ULE(s.regs[1], bv64(256))),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(r.regs[0] == bv64(118), z3.ULE(bv64(118), e.regs[1])),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 15. mako_rtr_write_405
register_spec(
    ProofSpec(
        name="mako_rtr_write_405",
        setup=lambda s: s.regions.append(MemRegion("dst", bv64(B0), bv64(256), writable=True)),
        precond=lambda s: z3.And(s.regs[1] == bv64(B0), z3.ULE(s.regs[2], bv64(256))),
        call_handler=_stub,
        postcond=lambda e, r: z3.Or(
            z3.And(
                z3.UGE(r.regs[0], bv64(148)),
                z3.ULE(r.regs[0], bv64(169)),
                z3.ULE(r.regs[0], e.regs[2]),
            ),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)

# 16. mako_rtr_mw_check
register_spec(
    ProofSpec(
        name="mako_rtr_mw_check",
        setup=lambda s: s.regions.extend(
            [
                MemRegion("m", bv64(B0), bv64(RMATCH_SIZE), writable=False),
                MemRegion("ae", bv64(B1), bv64(256), writable=False),
                MemRegion("gz", bv64(B2), bv64(8), writable=True),
            ]
        ),
        precond=lambda s: z3.And(
            s.regs[0] == bv64(B0),
            s.regs[2] == bv64(B1),
            z3.ULE(s.regs[3], bv64(256)),
            s.regs[4] == bv64(B2),
        ),
        call_handler=_stub,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(204)),
            z3.Or(
                load_le(r.mem, e.regs[4], 8) == bv64(0),
                load_le(r.mem, e.regs[4], 8) == bv64(1),
            ),
        ),
    )
)
