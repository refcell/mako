"""Formal Z3 specifications for src/utilities/net/yamux.S (14 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_UNDERFLOW = (1 << 64) - 3
_ERR_BOUNDS = (1 << 64) - 4
_ERR_IO = (1 << 64) - 12
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14

_HDR_LEN = 12
_MAX_DATA = 262144
_MAX_WIN = 16777216
_MAX_STREAMS = 16
_S_SIZE = 40
_STREAMS_OFF = 64
_SESS_SIZE = 704
_H_SIZE = 32

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000


def _call_stub(st, target, obs):
    if target == "mako_ymx_hdr_encode":
        clobber_caller_saved(st, f"yhe_{len(obs)}")
        r = z3.BitVec(f"yhe_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(r == bv64(_HDR_LEN), r == bv64(_ERR_BOUNDS), r == bv64(_ERR_INVALID))
        )
        st.regs[0] = r
        return True
    if target == "mako_ymx_find_stream":
        clobber_caller_saved(st, f"yfs_{len(obs)}")
        r = z3.BitVec(f"yfs_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, bv64(_MAX_STREAMS)), r == bv64(_ERR_NOT_FOUND)))
        st.regs[0] = r
        return True
    if target == "mako_ymx_alloc_slot":
        clobber_caller_saved(st, f"yas_{len(obs)}")
        r = z3.BitVec(f"yas_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(z3.ULT(r, bv64(_MAX_STREAMS)), r == bv64(_ERR_FULL)))
        st.regs[0] = r
        return True
    if target == "mako_ymx_apply_flags":
        clobber_caller_saved(st, f"yaf_{len(obs)}")
        return True
    return False


# 1. mako_ymx_hdr_encode(hdr, dst, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_hdr_encode",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_B0), bv64(_H_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_B1), st.regs[2], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(4096)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_HDR_LEN),
                r.regs[0] == bv64(_ERR_BOUNDS),
                r.regs[0] == bv64(_ERR_INVALID),
            ),
            z3.Implies(z3.ULT(e.regs[2], bv64(_HDR_LEN)), r.regs[0] == bv64(_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_HDR_LEN),
                load_le(r.mem, e.regs[1], 1) == z3.BitVecVal(0, 8),
            ),
        ),
    )
)


# 2. mako_ymx_hdr_decode(src, len, out)
register_spec(
    ProofSpec(
        name="mako_ymx_hdr_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("out", bv64(_B1), bv64(_H_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(4096)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_BOUNDS),
                r.regs[0] == bv64(_ERR_INVALID),
            ),
            z3.Implies(z3.ULT(e.regs[1], bv64(_HDR_LEN)), r.regs[0] == bv64(_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(3)),
            ),
        ),
    )
)


# 3. mako_ymx_session_init(s, role)
register_spec(
    ProofSpec(
        name="mako_ymx_session_init",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.If(
            z3.ULE(e.regs[1], bv64(1)),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[0], 8) == e.regs[1],
                load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[1] + bv64(1),
                load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        loops=(
            LoopInvariant(
                label=".Lysi_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(e.regs[1], bv64(1)),
                    z3.ULE(st.regs[4], bv64(_MAX_STREAMS)),
                    st.regs[3] == e.regs[0] + bv64(_STREAMS_OFF) + st.regs[4] * bv64(_S_SIZE),
                    load_le(st.mem, e.regs[0], 8) == e.regs[1],
                    load_le(st.mem, e.regs[0] + bv64(8), 8) == e.regs[1] + bv64(1),
                    load_le(st.mem, e.regs[0] + bv64(16), 8) == bv64(0),
                ),
                variant=lambda e, st: bv64(_MAX_STREAMS) - st.regs[4],
            ),
        ),
    )
)


# 4. mako_ymx_find_stream(s, stream_id)
register_spec(
    ProofSpec(
        name="mako_ymx_find_stream",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), False)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.Or(
            z3.ULT(r.regs[0], bv64(_MAX_STREAMS)), r.regs[0] == bv64(_ERR_NOT_FOUND)
        ),
        loops=(
            LoopInvariant(
                label=".Lyfs_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    e.regs[1] != bv64(0),
                    z3.ULE(st.regs[3], bv64(_MAX_STREAMS)),
                    st.regs[2] == e.regs[0] + bv64(_STREAMS_OFF) + st.regs[3] * bv64(_S_SIZE),
                ),
                variant=lambda e, st: bv64(_MAX_STREAMS) - st.regs[3],
            ),
        ),
    )
)


# 5. mako_ymx_alloc_slot(s)
register_spec(
    ProofSpec(
        name="mako_ymx_alloc_slot",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), False)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.Or(
            z3.ULT(r.regs[0], bv64(_MAX_STREAMS)), r.regs[0] == bv64(_ERR_FULL)
        ),
        loops=(
            LoopInvariant(
                label=".Lyas_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[2], bv64(_MAX_STREAMS)),
                    st.regs[1] == e.regs[0] + bv64(_STREAMS_OFF) + st.regs[2] * bv64(_S_SIZE),
                ),
                variant=lambda e, st: bv64(_MAX_STREAMS) - st.regs[2],
            ),
        ),
    )
)


# 6. mako_ymx_apply_flags(s, slot_idx, flags)
register_spec(
    ProofSpec(
        name="mako_ymx_apply_flags",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.BoolVal(True),
    )
)


# 7. mako_ymx_open_stream(s, stream_id_out, hdr_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_open_stream",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("sid", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("hdr", bv64(_B2), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            z3.ULE(st.regs[3], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_FULL),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 8. mako_ymx_accept_stream(s, stream_id, ack_hdr_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_accept_stream",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B1), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_FULL),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 9. mako_ymx_send_data_hdr(s, stream_id, data_len, hdr_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_send_data_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B1), st.regs[4], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            z3.ULE(st.regs[4], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
        ),
        call_handler=_call_stub,
    )
)


# 10. mako_ymx_on_data(s, stream_id, data_len, flags)
register_spec(
    ProofSpec(
        name="mako_ymx_on_data",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_IO),
            r.regs[0] == bv64(_ERR_OVERFLOW),
        ),
        call_handler=_call_stub,
    )
)


# 11. mako_ymx_on_window_update(s, stream_id, delta, flags)
register_spec(
    ProofSpec(
        name="mako_ymx_on_window_update",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_OVERFLOW),
        ),
        call_handler=_call_stub,
    )
)


# 12. mako_ymx_replenish_recv_win(s, stream_id, delta, hdr_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_replenish_recv_win",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B1), st.regs[4], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            z3.ULE(st.regs[4], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
        ),
        call_handler=_call_stub,
    )
)


# 13. mako_ymx_close_stream(s, stream_id, reset, hdr_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_close_stream",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B1), st.regs[4], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            z3.ULE(st.regs[4], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
        ),
        call_handler=_call_stub,
    )
)


# 14. mako_ymx_handle_control(s, hdr, reply_out, cap)
register_spec(
    ProofSpec(
        name="mako_ymx_handle_control",
        setup=lambda st: (
            st.regions.append(MemRegion("s", bv64(_B0), bv64(_SESS_SIZE), True)),
            st.regions.append(MemRegion("hdr", bv64(_B1), bv64(_H_SIZE), False)),
            st.regions.append(MemRegion("reply", bv64(_B2), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            z3.ULE(st.regs[3], bv64(4096)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(0),
            r.regs[0] == bv64(_HDR_LEN),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)
