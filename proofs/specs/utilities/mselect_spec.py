"""Formal Z3 specifications for src/utilities/net/mselect.S (13 functions)."""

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
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_UNDERFLOW = (1 << 64) - 3
_ERR_BOUNDS = (1 << 64) - 4
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_UNSUPPORTED = (1 << 64) - 16

_MAX_MSG = 1024
_MAX_PROTOS = 16
_HDR_STR_LEN = 18
_HDR_WIRE_LEN = 20
_NA_WIRE_LEN = 4
_STATE_SIZE = 64

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000
_B4 = 0x5000_0000
_B5 = 0x6000_0000


def _call_stub(st, target, obs):
    if target == "mako_msel_valid_payload":
        clobber_caller_saved(st, f"mvp_{len(obs)}")
        r = z3.BitVec(f"mvp_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_msel_bytes_eq":
        clobber_caller_saved(st, f"mbe_{len(obs)}")
        r = z3.BitVec(f"mbe_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_msel_is_header":
        clobber_caller_saved(st, f"mih_{len(obs)}")
        r = z3.BitVec(f"mih_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_msel_is_na":
        clobber_caller_saved(st, f"min_{len(obs)}")
        r = z3.BitVec(f"min_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_ma_uvarint_encode":
        cap = st.regs[2]
        clobber_caller_saved(st, f"mue_{len(obs)}")
        r = z3.BitVec(f"mue_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(10)), z3.ULE(r, cap)),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_ma_uvarint_decode":
        slen, vp, up = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"mud_{len(obs)}")
        r = z3.BitVec(f"mud_r_{len(obs)}", 64)
        val = z3.BitVec(f"mud_v_{len(obs)}", 64)
        used = z3.BitVec(f"mud_u_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.UGE(used, bv64(1)),
                    z3.ULE(used, bv64(10)),
                    z3.ULE(used, slen),
                ),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_OVERFLOW),
            )
        )
        st.mem = store_le(st.mem, vp, val, 8)
        st.mem = store_le(st.mem, up, used, 8)
        st.regs[0] = r
        return True
    if target == "mako_bufio_copy":
        clobber_caller_saved(st, f"bcp_{len(obs)}")
        return True
    if target == "mako_msel_encode_msg":
        cap = st.regs[3]
        clobber_caller_saved(st, f"mem_{len(obs)}")
        r = z3.BitVec(f"mem_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(r, bv64(3)), z3.ULE(r, bv64(_MAX_MSG + 11)), z3.ULE(r, cap)),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_msel_encode_header":
        cap = st.regs[1]
        clobber_caller_saved(st, f"meh_{len(obs)}")
        r = z3.BitVec(f"meh_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGE(cap, bv64(_HDR_WIRE_LEN)),
                r == bv64(_HDR_WIRE_LEN),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_msel_encode_na":
        cap = st.regs[1]
        clobber_caller_saved(st, f"men_{len(obs)}")
        r = z3.BitVec(f"men_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGE(cap, bv64(_NA_WIRE_LEN)),
                r == bv64(_NA_WIRE_LEN),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_msel_find_proto":
        n = st.regs[1]
        clobber_caller_saved(st, f"mfp_{len(obs)}")
        r = z3.BitVec(f"mfp_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, n), r == bv64(_ERR_NOT_FOUND)))
        st.regs[0] = r
        return True
    return False


# 1. mako_msel_bytes_eq(a, alen, b, blen)
register_spec(
    ProofSpec(
        name="mako_msel_bytes_eq",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("b", bv64(_B1), st.regs[3], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
            z3.ULE(st.regs[3], bv64(_MAX_MSG)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(e.regs[1] != e.regs[3], r.regs[0] == bv64(0)),
        ),
        loops=(
            LoopInvariant(
                label=".Lmbe_loop",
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


# 2. mako_msel_valid_payload(buf, len)
register_spec(
    ProofSpec(
        name="mako_msel_valid_payload",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(4096))),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(
                z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(_MAX_MSG))),
                r.regs[0] == bv64(0),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lmvp_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    e.regs[1] != bv64(0),
                    z3.ULE(e.regs[1], bv64(_MAX_MSG)),
                    z3.ULE(st.regs[2], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            ),
        ),
    )
)


# 3. mako_msel_encode_msg(payload, len, dst, cap)
register_spec(
    ProofSpec(
        name="mako_msel_encode_msg",
        setup=lambda st: (
            st.regions.append(MemRegion("payload", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("dst", bv64(_B1), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_MAX_MSG)),
            z3.ULE(st.regs[3], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(2)), z3.ULE(r.regs[0], e.regs[3])),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        call_handler=_call_stub,
    )
)


# 4. mako_msel_decode_msg(src, len, payload_out, payload_len_out, consumed_out)
register_spec(
    ProofSpec(
        name="mako_msel_decode_msg",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("pout", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("lout", bv64(_B2), bv64(8), True)),
            st.regions.append(MemRegion("cout", bv64(_B3), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[1], bv64(4096)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_OVERFLOW),
            ),
            z3.Implies(e.regs[1] == bv64(0), r.regs[0] == bv64(_ERR_UNDERFLOW)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(_MAX_MSG)),
                    z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 5. mako_msel_init(st, role, num_protos)
register_spec(
    ProofSpec(
        name="mako_msel_init",
        setup=lambda st: st.regions.append(MemRegion("st", bv64(_B0), bv64(_STATE_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.If(
            z3.And(
                z3.ULE(e.regs[1], bv64(1)),
                e.regs[2] != bv64(0),
                z3.ULE(e.regs[2], bv64(_MAX_PROTOS)),
            ),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[0], 8) == e.regs[1],
                load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
                load_le(r.mem, e.regs[0] + bv64(40), 8) == e.regs[2],
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
    )
)


# 6. mako_msel_is_header(buf, len)
register_spec(
    ProofSpec(
        name="mako_msel_is_header",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_MAX_MSG))),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(e.regs[1] != bv64(_HDR_STR_LEN), r.regs[0] == bv64(0)),
        ),
        call_handler=_call_stub,
    )
)


# 7. mako_msel_is_na(buf, len)
register_spec(
    ProofSpec(
        name="mako_msel_is_na",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_MAX_MSG))),
        postcond=lambda e, r: r.regs[0]
        == z3.If(
            z3.And(
                e.regs[1] == bv64(2),
                load_le(e.mem, e.regs[0], 1) == z3.BitVecVal(ord("n"), 8),
                load_le(e.mem, e.regs[0] + bv64(1), 1) == z3.BitVecVal(ord("a"), 8),
            ),
            bv64(1),
            bv64(0),
        ),
    )
)


# 8. mako_msel_encode_header(dst, cap)
register_spec(
    ProofSpec(
        name="mako_msel_encode_header",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[1], True)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(4096))),
        postcond=lambda e, r: z3.And(
            z3.Or(
                z3.And(z3.UGE(r.regs[0], bv64(3)), z3.ULE(r.regs[0], e.regs[1])),
                r.regs[0] == bv64(_ERR_BOUNDS),
                r.regs[0] == bv64(_ERR_INVALID),
            ),
            z3.Implies(z3.ULT(e.regs[1], bv64(_HDR_WIRE_LEN)), r.regs[0] == bv64(_ERR_BOUNDS)),
        ),
        call_handler=_call_stub,
    )
)


# 9. mako_msel_encode_na(dst, cap)
register_spec(
    ProofSpec(
        name="mako_msel_encode_na",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[1], True)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(4096))),
        postcond=lambda e, r: z3.If(
            z3.UGE(e.regs[1], bv64(_NA_WIRE_LEN)),
            z3.And(
                r.regs[0] == bv64(_NA_WIRE_LEN),
                load_le(r.mem, e.regs[0], 1) == z3.BitVecVal(3, 8),
                load_le(r.mem, e.regs[0] + bv64(1), 1) == z3.BitVecVal(ord("n"), 8),
                load_le(r.mem, e.regs[0] + bv64(2), 1) == z3.BitVecVal(ord("a"), 8),
                load_le(r.mem, e.regs[0] + bv64(3), 1) == z3.BitVecVal(0x0A, 8),
            ),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
    )
)


# 10. mako_msel_find_proto(protos, num_protos, name, name_len)
register_spec(
    ProofSpec(
        name="mako_msel_find_proto",
        setup=lambda st: (
            st.regions.append(MemRegion("protos", bv64(_B0), bv64(_MAX_PROTOS * 16), False)),
            st.regions.append(MemRegion("name", bv64(_B1), st.regs[3], False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(_MAX_MSG)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULT(r.regs[0], e.regs[1]), r.regs[0] == bv64(_ERR_NOT_FOUND)
        ),
        loops=(
            LoopInvariant(
                label=".Lmfp_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(e.regs[1], bv64(_MAX_PROTOS)),
                    z3.ULE(st.regs[23], e.regs[1]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[23],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 11. mako_msel_initiator_start(st, protos, out, cap)
register_spec(
    ProofSpec(
        name="mako_msel_initiator_start",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_STATE_SIZE), True)),
            st.regions.append(MemRegion("protos", bv64(_B1), bv64(_MAX_PROTOS * 16), False)),
            st.regions.append(MemRegion("out", bv64(_B2), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            z3.ULE(st.regs[3], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(_HDR_WIRE_LEN)), z3.ULE(r.regs[0], e.regs[3])),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        call_handler=_call_stub,
    )
)


# 12. mako_msel_step_initiator(st, protos, msg, msg_len, reply_out, cap)
register_spec(
    ProofSpec(
        name="mako_msel_step_initiator",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_STATE_SIZE), True)),
            st.regions.append(MemRegion("protos", bv64(_B1), bv64(_MAX_PROTOS * 16), False)),
            st.regions.append(MemRegion("msg", bv64(_B2), st.regs[3], False)),
            st.regions.append(MemRegion("reply", bv64(_B3), st.regs[5], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[3], bv64(_MAX_MSG)),
            z3.ULE(st.regs[5], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[5]),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_UNSUPPORTED),
        ),
        call_handler=_call_stub,
    )
)


# 13. mako_msel_step_responder(st, protos, msg, msg_len, reply_out, cap)
register_spec(
    ProofSpec(
        name="mako_msel_step_responder",
        setup=lambda st: (
            st.regions.append(MemRegion("st", bv64(_B0), bv64(_STATE_SIZE), True)),
            st.regions.append(MemRegion("protos", bv64(_B1), bv64(_MAX_PROTOS * 16), False)),
            st.regions.append(MemRegion("msg", bv64(_B2), st.regs[3], False)),
            st.regions.append(MemRegion("reply", bv64(_B3), st.regs[5], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            st.regs[4] == bv64(_B3),
            z3.ULE(st.regs[3], bv64(_MAX_MSG)),
            z3.ULE(st.regs[5], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[5]),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        call_handler=_call_stub,
    )
)
