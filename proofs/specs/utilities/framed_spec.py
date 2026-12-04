"""100% formal machine-code proofs for src/utilities/io/framed.S (framed binary streams)."""

from typing import List, Sequence, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_OVERFLOW = -2
_MAKO_ERR_BOUNDS = -4
_MAKO_ERR_IO = -12
_MAKO_ERR_NOT_FOUND = -13

_BUFIO_MAX_CAP = 65536
_BUFIO_MAX_RETRIES = 64
_FRAMED_HDR_MAX = 10

_FRMC_SIZE = 24
_BUFR_SIZE = 48
_BUFW_SIZE = 40

_CFG_BASE = 0x30000000
_BUFR_BASE = 0x31000000
_BUFW_BASE = 0x32000000
_SRC_BASE = 0x33000000
_DST_BASE = 0x34000000
_OUT1_BASE = 0x35000000
_OUT2_BASE = 0x36000000
_BUF_CAP = 65536


def _in_set(v: z3.BitVecRef, vals: Sequence[int]) -> z3.BoolRef:
    return z3.Or(*(v == bv64(c) for c in vals))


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


def _framed_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_framed_u32be_encode":
        val, dst = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 4, True, obs, f"{tag}_dst")
        rv = z3.BitVec(f"u32e_{tag}", 64)
        st.path_conds.append(
            rv == z3.If(z3.ULE(val, bv64(0xFFFFFFFF)), bv64(_MAKO_OK), bv64(_MAKO_ERR_OVERFLOW))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_framed_u32be_decode":
        check_mem_access(st, st.regs[0], 4, False, obs, f"{tag}_src")
        rv = z3.BitVec(f"u32d_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(0xFFFFFFFF)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_uvarint_encode":
        dst, cap = st.regs[1], st.regs[2]
        _check_slice(st, dst, cap, True, obs, f"{tag}_dst")
        rv = z3.BitVec(f"uve_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(10)), z3.ULE(rv, cap)),
                rv == bv64(_MAKO_ERR_BOUNDS),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufio_copy":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_d")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_s")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_framed_uvarint_peek":
        src, slen, vo, uo = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, src, slen, False, obs, f"{tag}_s")
        check_mem_access(st, vo, 8, True, obs, f"{tag}_vo")
        check_mem_access(st, uo, 8, True, obs, f"{tag}_uo")
        rv = z3.BitVec(f"uvp_{tag}", 64)
        val = z3.BitVec(f"uvpv_{tag}", 64)
        used = z3.BitVec(f"uvpu_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_NOT_FOUND, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And(z3.UGE(used, bv64(1)), z3.ULE(used, bv64(10)), z3.ULE(used, slen)),
                ),
            )
        )
        st.mem = st.mem.store(vo, val, 8)
        st.mem = st.mem.store(uo, used, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufr_take":
        r, dst, want = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, r, _BUFR_SIZE, True, obs, f"{tag}_r")
        _check_slice(st, dst, want, True, obs, f"{tag}_d")
        rv = z3.BitVec(f"brt_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, want))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufr_fill":
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, f"{tag}_r")
        rv = z3.BitVec(f"brf_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv < bv64(0), z3.And(z3.UGE(rv, bv64(0)), z3.ULE(rv, bv64(_BUFIO_MAX_CAP))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_framed_read_byte":
        r, bo = st.regs[0], st.regs[1]
        check_mem_access(st, r, _BUFR_SIZE, True, obs, f"{tag}_r")
        check_mem_access(st, bo, 1, True, obs, f"{tag}_bo")
        rv = z3.BitVec(f"frb_{tag}", 64)
        b = z3.BitVec(f"frbb_{tag}", 8)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        st.mem = st.mem.store(bo, b, 1)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufr_read_exact":
        r, dst, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, r, _BUFR_SIZE, True, obs, f"{tag}_r")
        _check_slice(st, dst, n, True, obs, f"{tag}_d")
        rv = z3.BitVec(f"bre_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_framed_read_u32be_hdr", "mako_framed_read_uvarint_hdr"):
        r, po = st.regs[0], st.regs[2]
        check_mem_access(st, r, _BUFR_SIZE, True, obs, f"{tag}_r")
        check_mem_access(st, po, 8, True, obs, f"{tag}_po")
        rv = z3.BitVec(f"rh_{tag}", 64)
        pl = z3.BitVec(f"rhp_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        st.mem = st.mem.store(po, pl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_framed_read_hdr":
        cfg, r, po = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, cfg, _FRMC_SIZE, False, obs, f"{tag}_cfg")
        check_mem_access(st, r, _BUFR_SIZE, True, obs, f"{tag}_r")
        check_mem_access(st, po, 8, True, obs, f"{tag}_po")
        rv = z3.BitVec(f"frh_{tag}", 64)
        pl = z3.BitVec(f"frhp_{tag}", 64)
        st.path_conds.append(
            z3.And(
                z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)),
                z3.Implies(rv == bv64(_MAKO_OK), z3.ULE(pl, bv64(_BUFIO_MAX_CAP))),
            )
        )
        st.mem = st.mem.store(po, pl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufw_write":
        w, src, slen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, w, _BUFW_SIZE, True, obs, f"{tag}_w")
        _check_slice(st, src, slen, False, obs, f"{tag}_s")
        rv = z3.BitVec(f"bww_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bufw_flush":
        check_mem_access(st, st.regs[0], _BUFW_SIZE, True, obs, f"{tag}_w")
        rv = z3.BitVec(f"bwf_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_framed_write_frame":
        cfg, w, pay, plen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, cfg, _FRMC_SIZE, False, obs, f"{tag}_cfg")
        check_mem_access(st, w, _BUFW_SIZE, True, obs, f"{tag}_w")
        _check_slice(st, pay, plen, False, obs, f"{tag}_p")
        rv = z3.BitVec(f"fwf_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(_MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise AssertionError(f"Unexpected call target in framed.S: {target}")


# 1. mako_framed_cfg_init
register_spec(
    ProofSpec(
        name="mako_framed_cfg_init",
        setup=lambda st: st.regions.append(
            MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_CFG_BASE),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, e.regs[0], 8), bv64(1)),
                    z3.UGE(load_le(r.mem, e.regs[0] + bv64(8), 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[0] + bv64(8), 8), bv64(_BUFIO_MAX_CAP)),
                    z3.UGE(load_le(r.mem, e.regs[0] + bv64(16), 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[0] + bv64(16), 8), bv64(_BUFIO_MAX_RETRIES)),
                ),
            ),
        ),
    )
)

# 2. mako_framed_u32be_encode
register_spec(
    ProofSpec(
        name="mako_framed_u32be_encode",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(4), True)),
        precond=lambda st: st.regs[1] == bv64(_DST_BASE),
        postcond=lambda e, r: z3.And(
            r.regs[0]
            == z3.If(
                z3.ULE(e.regs[0], bv64(0xFFFFFFFF)),
                bv64(_MAKO_OK),
                bv64(_MAKO_ERR_OVERFLOW),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.Extract(7, 0, load_le(r.mem, e.regs[1], 1))
                    == z3.Extract(31, 24, e.regs[0]),
                    z3.Extract(7, 0, load_le(r.mem, e.regs[1] + bv64(1), 1))
                    == z3.Extract(23, 16, e.regs[0]),
                    z3.Extract(7, 0, load_le(r.mem, e.regs[1] + bv64(2), 1))
                    == z3.Extract(15, 8, e.regs[0]),
                    z3.Extract(7, 0, load_le(r.mem, e.regs[1] + bv64(3), 1))
                    == z3.Extract(7, 0, e.regs[0]),
                ),
            ),
        ),
    )
)

# 3. mako_framed_u32be_decode
register_spec(
    ProofSpec(
        name="mako_framed_u32be_decode",
        setup=lambda st: st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(4), False)),
        precond=lambda st: st.regs[0] == bv64(_SRC_BASE),
        postcond=lambda e, r: z3.And(
            r.regs[0]
            == z3.ZeroExt(
                32,
                z3.Concat(
                    z3.Extract(7, 0, load_le(e.mem, e.regs[0], 1)),
                    z3.Extract(7, 0, load_le(e.mem, e.regs[0] + bv64(1), 1)),
                    z3.Extract(7, 0, load_le(e.mem, e.regs[0] + bv64(2), 1)),
                    z3.Extract(7, 0, load_le(e.mem, e.regs[0] + bv64(3), 1)),
                ),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 4. mako_framed_uvarint_len
register_spec(
    ProofSpec(
        name="mako_framed_uvarint_len",
        loops=[
            LoopInvariant(
                label=".Lfruvl_loop",
                invariant=lambda e, st: z3.And(
                    z3.UGE(st.regs[1], bv64(1)),
                    z3.ULE(st.regs[1], bv64(10)),
                    z3.LShR(st.regs[0], bv64(7) * (bv64(10) - st.regs[1])) == bv64(0),
                ),
                variant=lambda e, st: bv64(10) - st.regs[1],
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0], bv64(10)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 5. mako_framed_hdr_size
register_spec(
    ProofSpec(
        name="mako_framed_hdr_size",
        loops=[
            LoopInvariant(
                label=".Lfrhs_uv_loop",
                invariant=lambda e, st: z3.And(
                    e.regs[0] == bv64(1),
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(10)),
                    z3.LShR(st.regs[1], bv64(7) * (bv64(10) - st.regs[2])) == bv64(0),
                ),
                variant=lambda e, st: bv64(10) - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.ULE(r.regs[0], bv64(10)),
            z3.Implies(z3.UGT(e.regs[0], bv64(1)), r.regs[0] == bv64(0)),
            z3.Implies(
                z3.And(e.regs[0] == bv64(0), z3.ULE(e.regs[1], bv64(0xFFFFFFFF))),
                r.regs[0] == bv64(4),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 6. mako_framed_uvarint_peek
register_spec(
    ProofSpec(
        name="mako_framed_uvarint_peek",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("vo", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("uo", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_BUF_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lfruvp_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[4], bv64(10)),
                    st.regs[6] == st.regs[4] * bv64(7),
                ),
                variant=lambda e, st: bv64(10) - st.regs[4],
            )
        ],
        postcond=lambda e, r: z3.And(
            _in_set(
                r.regs[0],
                (_MAKO_OK, _MAKO_ERR_NOT_FOUND, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(10)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
                ),
            ),
        ),
    )
)

# 7. mako_framed_encode_mem
register_spec(
    ProofSpec(
        name="mako_framed_encode_mem",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("pay", bv64(_SRC_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_BUF_CAP), True)),
            st.regions.append(MemRegion("ol", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_DST_BASE),
            z3.ULE(st.regs[4], bv64(_BUF_CAP)),
            st.regs[5] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[4]),
            ),
        ),
        call_handler=_framed_call_handler,
    )
)

# 8. mako_framed_decode_mem
register_spec(
    ProofSpec(
        name="mako_framed_decode_mem",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("ho", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("po", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            st.regs[4] == bv64(_OUT2_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(
                r.regs[0],
                (_MAKO_OK, _MAKO_ERR_NOT_FOUND, _MAKO_ERR_OVERFLOW, _MAKO_ERR_INVALID),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
                    z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
                    z3.ULE(
                        load_le(r.mem, e.regs[3], 8) + load_le(r.mem, e.regs[4], 8),
                        e.regs[2],
                    ),
                ),
            ),
        ),
        call_handler=_framed_call_handler,
    )
)

# 9. mako_framed_read_byte
register_spec(
    ProofSpec(
        name="mako_framed_read_byte",
        setup=lambda st: (
            st.regions.append(MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)),
            st.regions.append(MemRegion("bo", bv64(_OUT1_BASE), bv64(1), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUFR_BASE),
            st.regs[1] == bv64(_OUT1_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lfrrb_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    z3.ULE(st.regs[21], bv64(_BUFIO_MAX_RETRIES)),
                    z3.ULE(st.regs[22], st.regs[21]),
                ),
                variant=lambda e, st: st.regs[21] - st.regs[22],
            )
        ],
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=_framed_call_handler,
    )
)

# 10. mako_framed_read_u32be_hdr
register_spec(
    ProofSpec(
        name="mako_framed_read_u32be_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)),
            st.regions.append(MemRegion("po", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUFR_BASE),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(0xFFFFFFFF)),
            ),
        ),
        call_handler=_framed_call_handler,
    )
)

# 11. mako_framed_read_uvarint_hdr
register_spec(
    ProofSpec(
        name="mako_framed_read_uvarint_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)),
            st.regions.append(MemRegion("po", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUFR_BASE),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lfrruv_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(_FRAMED_HDR_MAX)),
                ),
                variant=lambda e, st: bv64(_FRAMED_HDR_MAX) - st.regs[22],
            )
        ],
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=_framed_call_handler,
    )
)

# 12. mako_framed_read_hdr
register_spec(
    ProofSpec(
        name="mako_framed_read_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)),
            st.regions.append(MemRegion("po", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUFR_BASE),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(_BUFIO_MAX_CAP)),
            ),
        ),
        call_handler=_framed_call_handler,
    )
)

# 13. mako_framed_read_frame
register_spec(
    ProofSpec(
        name="mako_framed_read_frame",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_BUF_CAP), True)),
            st.regions.append(MemRegion("ol", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUFR_BASE),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_BUF_CAP)),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[3]),
            ),
        ),
        call_handler=_framed_call_handler,
    )
)

# 14. mako_framed_write_frame
register_spec(
    ProofSpec(
        name="mako_framed_write_frame",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("w", bv64(_BUFW_BASE), bv64(_BUFW_SIZE), True)),
            st.regions.append(MemRegion("pay", bv64(_SRC_BASE), bv64(_BUF_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUFW_BASE),
            st.regs[2] == bv64(_SRC_BASE),
            z3.ULE(st.regs[3], bv64(_BUF_CAP)),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=_framed_call_handler,
    )
)

# 15. mako_framed_write_and_flush
register_spec(
    ProofSpec(
        name="mako_framed_write_and_flush",
        setup=lambda st: (
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_FRMC_SIZE), False)),
            st.regions.append(MemRegion("w", bv64(_BUFW_BASE), bv64(_BUFW_SIZE), True)),
            st.regions.append(MemRegion("pay", bv64(_SRC_BASE), bv64(_BUF_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUFW_BASE),
            st.regs[2] == bv64(_SRC_BASE),
            z3.ULE(st.regs[3], bv64(_BUF_CAP)),
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=_framed_call_handler,
    )
)

# 16. mako_framed_skip_bytes
register_spec(
    ProofSpec(
        name="mako_framed_skip_bytes",
        setup=lambda st: st.regions.append(
            MemRegion("r", bv64(_BUFR_BASE), bv64(_BUFR_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_BUFR_BASE),
        loops=[
            LoopInvariant(
                label=".Lfrsk_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(128),
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    st.regs[19] == e.regs[0],
                    z3.ULE(st.regs[20], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(_BUFIO_MAX_CAP)),
                    st.regs[21] == e.regs[2],
                ),
                variant=lambda e, st: st.regs[20],
            )
        ],
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=_framed_call_handler,
    )
)
