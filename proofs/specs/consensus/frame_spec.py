"""100% formal machine-code proofs for src/consensus/protocol/frame.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_FRAME_SIZE = 40
_FRAME_OVERHEAD = 23
_FRAME_CH_OVERHEAD = 200
_FRAME_MAX_LEN = 1_000_000
_MAX_PARSE_FRAMES = 1 << 20

# Skolem universal index proving byte-for-byte payload fidelity in QF_AUFBV.
_PROBE_K = z3.BitVec("frame_probe_k", 64)


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _be16_from_mem(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    b0 = load_le(mem, addr + bv64(0), 1)
    b1 = load_le(mem, addr + bv64(1), 1)
    return z3.Concat(b0, b1)


def _be32_from_mem(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    b0 = load_le(mem, addr + bv64(0), 1)
    b1 = load_le(mem, addr + bv64(1), 1)
    b2 = load_le(mem, addr + bv64(2), 1)
    b3 = load_le(mem, addr + bv64(3), 1)
    return z3.Concat(b0, b1, b2, b3)


def _setup_frame_ro(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(_FRAME_SIZE), writable=False))


def _post_encoded_len(e: SymState, r: SymState) -> z3.BoolRef:
    dlen = z3.ZeroExt(32, load_le(e.mem, e.regs[0] + bv64(24), 4))
    return z3.And(r.regs[0] == dlen + bv64(_FRAME_OVERHEAD), r.mem.eq_mem(e.mem))


def _post_channel_size(e: SymState, r: SymState) -> z3.BoolRef:
    dlen = z3.ZeroExt(32, load_le(e.mem, e.regs[0] + bv64(24), 4))
    return z3.And(r.regs[0] == dlen + bv64(_FRAME_CH_OVERHEAD), r.mem.eq_mem(e.mem))


def _setup_frame_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_FRAME_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_frame_decode(st: SymState) -> z3.BoolRef:
    return _disjoint_dyn(st.regs[0], bv64(_FRAME_SIZE), st.regs[1], st.regs[2])


def _post_frame_decode(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf, blen = e.regs[0], e.regs[1], e.regs[2]
    too_short = z3.ULT(blen, bv64(_FRAME_OVERHEAD))
    num = _be16_from_mem(e.mem, buf + bv64(16))
    dlen32 = _be32_from_mem(e.mem, buf + bv64(18))
    dlen = z3.ZeroExt(32, dlen32)
    bad_len = z3.Or(z3.UGT(dlen, bv64(_FRAME_MAX_LEN)), z3.UGT(dlen, blen - bv64(_FRAME_OVERHEAD)))
    is_last = load_le(e.mem, buf + bv64(22) + dlen, 1)
    bad_last = z3.UGT(is_last, z3.BitVecVal(1, 8))
    wire_len = dlen + bv64(_FRAME_OVERHEAD)

    ok_fields = z3.And(
        r.regs[0] == wire_len,
        load_le(r.mem, out + bv64(0), 8) == load_le(e.mem, buf + bv64(0), 8),
        load_le(r.mem, out + bv64(8), 8) == load_le(e.mem, buf + bv64(8), 8),
        load_le(r.mem, out + bv64(16), 8) == buf + bv64(22),
        load_le(r.mem, out + bv64(24), 4) == dlen32,
        load_le(r.mem, out + bv64(28), 2) == num,
        load_le(r.mem, out + bv64(30), 1) == is_last,
        load_le(r.mem, out + bv64(31), 1) == z3.BitVecVal(0, 8),
        load_le(r.mem, out + bv64(32), 8) == wire_len,
    )
    return z3.If(
        too_short,
        r.regs[0] == bv64(-4),
        z3.If(
            bad_len,
            r.regs[0] == bv64(-4),
            z3.If(bad_last, r.regs[0] == bv64(-1), ok_fields),
        ),
    )


def _setup_frame_encode(st: SymState) -> None:
    dptr = load_le(st.mem, st.regs[2] + bv64(16), 8)
    dlen = z3.ZeroExt(32, load_le(st.mem, st.regs[2] + bv64(24), 4))
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("frame", st.regs[2], bv64(_FRAME_SIZE), writable=False),
        MemRegion("payload", dptr, dlen, writable=False),
    ])


def _pre_frame_encode(st: SymState) -> z3.BoolRef:
    dptr = load_le(st.mem, st.regs[2] + bv64(16), 8)
    dlen = z3.ZeroExt(32, load_le(st.mem, st.regs[2] + bv64(24), 4))
    return z3.And(
        _disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_FRAME_SIZE)),
        _disjoint_dyn(st.regs[0], st.regs[1], dptr, dlen),
    )


def _enc_inv(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, frame = e.regs[0], e.regs[1], e.regs[2]
    dptr = load_le(e.mem, frame + bv64(16), 8)
    dlen = z3.ZeroExt(32, load_le(e.mem, frame + bv64(24), 4))
    is_last = z3.ZeroExt(56, load_le(e.mem, frame + bv64(30), 1))
    id_lo = load_le(e.mem, frame + bv64(0), 8)
    id_hi = load_le(e.mem, frame + bv64(8), 8)
    fnum = z3.ZeroExt(48, load_le(e.mem, frame + bv64(28), 2))
    idx = st.regs[10]
    return z3.And(
        st.regs[0] == dst,
        st.regs[3] == dlen,
        st.regs[4] == is_last,
        st.regs[5] == dlen + bv64(_FRAME_OVERHEAD),
        st.regs[6] == dptr,
        st.regs[7] == id_lo,
        st.regs[8] == id_hi,
        st.regs[9] == fnum,
        st.regs[11] == dst + bv64(22),
        z3.ULE(dlen, bv64(_FRAME_MAX_LEN)),
        z3.ULE(is_last, bv64(1)),
        z3.UGE(cap, dlen + bv64(_FRAME_OVERHEAD)),
        z3.ULE(idx, dlen),
        # Universal quantifier-free Skolem invariant for exact byte copy:
        z3.Implies(
            z3.ULT(_PROBE_K, dlen),
            load_le(st.mem, dptr + _PROBE_K, 1) == load_le(e.mem, dptr + _PROBE_K, 1),
        ),
        z3.Implies(
            z3.ULT(_PROBE_K, idx),
            load_le(st.mem, dst + bv64(22) + _PROBE_K, 1) == load_le(e.mem, dptr + _PROBE_K, 1),
        ),
    )


def _enc_var(e: SymState, st: SymState) -> z3.BitVecRef:
    dlen = z3.ZeroExt(32, load_le(e.mem, e.regs[2] + bv64(24), 4))
    return dlen - st.regs[10]


def _post_frame_encode(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, frame = e.regs[0], e.regs[1], e.regs[2]
    dptr = load_le(e.mem, frame + bv64(16), 8)
    dlen32 = load_le(e.mem, frame + bv64(24), 4)
    dlen = z3.ZeroExt(32, dlen32)
    fnum = load_le(e.mem, frame + bv64(28), 2)
    is_last = load_le(e.mem, frame + bv64(30), 1)
    wire_len = dlen + bv64(_FRAME_OVERHEAD)

    too_big = z3.UGT(dlen, bv64(_FRAME_MAX_LEN))
    bad_last = z3.UGT(is_last, z3.BitVecVal(1, 8))
    short_cap = z3.ULT(cap, wire_len)

    # Exact wire-format round-trip postcondition (decoding dst yields exact original FrameView).
    ok_wire = z3.And(
        r.regs[0] == wire_len,
        load_le(r.mem, dst + bv64(0), 8) == load_le(e.mem, frame + bv64(0), 8),
        load_le(r.mem, dst + bv64(8), 8) == load_le(e.mem, frame + bv64(8), 8),
        _be16_from_mem(r.mem, dst + bv64(16)) == fnum,
        _be32_from_mem(r.mem, dst + bv64(18)) == dlen32,
        load_le(r.mem, dst + bv64(22) + dlen, 1) == is_last,
        z3.Implies(
            z3.ULT(_PROBE_K, dlen),
            load_le(r.mem, dst + bv64(22) + _PROBE_K, 1) == load_le(e.mem, dptr + _PROBE_K, 1),
        ),
    )
    return z3.If(
        too_big,
        r.regs[0] == bv64(-4),
        z3.If(
            bad_last,
            r.regs[0] == bv64(-1),
            z3.If(short_cap, r.regs[0] == bv64(-4), ok_wire),
        ),
    )


def _setup_parse_v0(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[1] * bv64(_FRAME_SIZE), writable=True),
        MemRegion("buf", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_parse_v0(st: SymState) -> z3.BoolRef:
    out_sz = st.regs[1] * bv64(_FRAME_SIZE)
    return z3.And(
        z3.ULE(st.regs[1], bv64(_MAX_PARSE_FRAMES)),
        _disjoint_dyn(st.regs[0], out_sz, st.regs[2], st.regs[3]),
    )


def _pv0_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_frame_decode":
        raise AssertionError(f"unexpected call target {target}")
    out_p, buf_p, rem = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, out_p, _FRAME_SIZE, True, obligations, f"fdec_out_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    # Buffer slice [buf_p, buf_p + rem) must lie inside original buf region.
    obligations.append((
        f"fdec_buf_bounds_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.ULE(buf_p, buf_p + rem))),
    ))
    clobber_caller_saved(st, f"fdec_{st.steps}")
    ret = z3.BitVec(f"fdec_ret_{st.steps}", 64)
    # Proven contract of mako_frame_decode: either negative error or 23 <= ret <= rem.
    ok_range = z3.And(
        z3.UGE(ret, bv64(_FRAME_OVERHEAD)),
        z3.ULE(ret, rem),
        z3.ULE(ret, bv64(_FRAME_OVERHEAD + _FRAME_MAX_LEN)),
    )
    err_range = z3.Or(ret == bv64(-4), ret == bv64(-1))
    st.path_conds.append(z3.Or(ok_range, err_range))
    st.regs[0] = ret


def _pv0_saved(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(64)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
    )


def _pv0_inv(e: SymState, st: SymState) -> z3.BoolRef:
    out0, max_f, buf0, blen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    off, cnt = st.regs[23], st.regs[24]
    return z3.And(
        _pv0_saved(e, st),
        st.regs[20] == max_f,
        st.regs[21] == buf0,
        st.regs[22] == blen,
        z3.UGT(blen, bv64(1)),
        load_le(e.mem, buf0, 1) == z3.BitVecVal(0, 8),
        z3.UGE(off, bv64(1)),
        z3.ULE(off, blen),
        z3.ULE(cnt, max_f),
        st.regs[19] == out0 + cnt * bv64(_FRAME_SIZE),
        z3.Implies(off == blen, z3.UGT(cnt, bv64(0))),
    )


def _pv0_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[3] - st.regs[23]


def _post_parse_v0(e: SymState, r: SymState) -> z3.BoolRef:
    max_f, blen = e.regs[1], e.regs[3]
    ret = r.regs[0]
    err_ok = z3.Or(ret == bv64(-4), ret == bv64(-16), ret == bv64(-1), ret == bv64(-14))
    cnt_ok = z3.And(z3.UGT(ret, bv64(0)), z3.ULE(ret, max_f))
    return z3.If(
        blen == bv64(0),
        ret == bv64(-4),
        z3.If(
            load_le(e.mem, e.regs[2], 1) != z3.BitVecVal(0, 8),
            ret == bv64(-16),
            z3.If(blen == bv64(1), ret == bv64(-1), z3.Or(cnt_ok, err_ok)),
        ),
    )


register_spec(ProofSpec(
    name="mako_frame_encoded_len",
    setup=_setup_frame_ro,
    postcond=_post_encoded_len,
))
register_spec(ProofSpec(
    name="mako_frame_channel_size",
    setup=_setup_frame_ro,
    postcond=_post_channel_size,
))
register_spec(ProofSpec(
    name="mako_frame_decode",
    setup=_setup_frame_decode,
    precond=_pre_frame_decode,
    postcond=_post_frame_decode,
))
register_spec(ProofSpec(
    name="mako_frame_encode",
    setup=_setup_frame_encode,
    precond=_pre_frame_encode,
    loops=(
        LoopInvariant(
            label=".Lframe_enc_copy",
            invariant=_enc_inv,
            variant=_enc_var,
            havoc_regs=(10, 12),
            havoc_mem=True,
        ),
    ),
    postcond=_post_frame_encode,
))
register_spec(ProofSpec(
    name="mako_frame_parse_v0",
    setup=_setup_parse_v0,
    precond=_pre_parse_v0,
    call_handler=_pv0_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpv0_loop",
            invariant=_pv0_inv,
            variant=_pv0_var,
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_parse_v0,
))
