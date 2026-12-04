"""100% formal machine-code proofs for src/utilities/metrics/otlp.S (W3C Trace Context)."""

from typing import List, Sequence, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_BOUNDS = -4

_OTLP_TP_LEN = 55
_OTLP_HDR_LEN = 70
_OTLP_MAX_HDR = 256
_OTLP_MAX_TS = 512
_OTLP_MAX_NAME = 128
_OTLP_STATUS_ERROR = 2

_OTLP_CTX_TRACE_ID = 0
_OTLP_CTX_SPAN_ID = 16
_OTLP_CTX_FLAGS = 24
_OTLP_CTX_SIZE = 32

_OTLP_SPAN_TRACE_ID = 0
_OTLP_SPAN_ID = 16
_OTLP_SPAN_PARENT_ID = 24
_OTLP_SPAN_START_NS = 32
_OTLP_SPAN_END_NS = 40
_OTLP_SPAN_FLAGS = 48
_OTLP_SPAN_STATUS = 56
_OTLP_SPAN_SIZE = 64

_BUF_A = 0x30000000
_DST_BASE = 0x31000000
_CTX_BASE = 0x32000000
_CTX2_BASE = 0x33000000
_SPAN_BASE = 0x34000000
_PRNG_BASE = 0x35000000
_OUT1_BASE = 0x36000000
_OUT2_BASE = 0x37000000
_CAP = 1024


def _in_set(v: z3.BitVecRef, vals: Sequence[int]) -> z3.BoolRef:
    return z3.Or(*(v == bv64(c) for c in vals))


def _bool01(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(v == bv64(0), v == bv64(1))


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


def _otlp_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_otlp_trim_ws":
        p, plen, so, to = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, p, plen, False, obs, f"{tag}_p")
        check_mem_access(st, so, 8, True, obs, f"{tag}_so")
        check_mem_access(st, to, 8, True, obs, f"{tag}_to")
        s = z3.BitVec(f"ts_{tag}", 64)
        tl = z3.BitVec(f"tl_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(s, plen), z3.ULE(tl, plen), z3.ULE(s + tl, plen)))
        st.mem = st.mem.store(so, s, 8)
        st.mem = st.mem.store(to, tl, 8)
        clobber_caller_saved(st, tag)
        return
    if target == "mako_otlp_lhex_decode":
        dst, src, nb = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, dst, nb, True, obs, f"{tag}_d")
        _check_slice(st, src, nb * bv64(2), False, obs, f"{tag}_s")
        rv = z3.BitVec(f"ld_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_check_seps":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_p")
        rv = z3.BitVec(f"cs_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_ctx_is_valid":
        check_mem_access(st, st.regs[0], _OTLP_CTX_SIZE, False, obs, f"{tag}_ctx")
        rv = z3.BitVec(f"cv_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_hex_encode":
        dst, src, nb = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, dst, nb * bv64(2), True, obs, f"{tag}_d")
        _check_slice(st, src, nb, False, obs, f"{tag}_s")
        clobber_caller_saved(st, tag)
        st.regs[0] = nb * bv64(2)
        return
    if target == "mako_otlp_format_traceparent":
        ctx, dst, dcap, olen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, ctx, _OTLP_CTX_SIZE, False, obs, f"{tag}_ctx")
        _check_slice(st, dst, dcap, True, obs, f"{tag}_dst")
        check_mem_access(st, olen, 8, True, obs, f"{tag}_ol")
        rv = z3.BitVec(f"ft_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)))
        st.mem = st.mem.store(olen, bv64(_OTLP_TP_LEN), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_http_copy_bytes":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_d")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_s")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obs, f"{tag}_prng")
        rv = z3.BitVec(f"rng_{tag}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_nonzero_span_id":
        avoid = st.regs[1]
        rv = z3.BitVec(f"nzs_{tag}", 64)
        st.path_conds.append(z3.And(rv != bv64(0), rv != avoid))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_new_root":
        prng, out = st.regs[0], st.regs[2]
        check_mem_access(st, prng, 32, True, obs, f"{tag}_prng")
        check_mem_access(st, out, _OTLP_CTX_SIZE, True, obs, f"{tag}_out")
        tlo = z3.BitVec(f"rtlo_{tag}", 64)
        thi = z3.BitVec(f"rthi_{tag}", 64)
        sid = z3.BitVec(f"rsid_{tag}", 64)
        flg = z3.BitVec(f"rflg_{tag}", 64)
        st.path_conds.append(
            z3.And((tlo | thi) != bv64(0), sid != bv64(0), z3.ULE(flg, bv64(0xFF)))
        )
        st.mem = st.mem.store(out + bv64(0), tlo, 8)
        st.mem = st.mem.store(out + bv64(8), thi, 8)
        st.mem = st.mem.store(out + bv64(16), sid, 8)
        st.mem = st.mem.store(out + bv64(24), flg, 8)
        clobber_caller_saved(st, tag)
        return
    if target == "mako_otlp_derive_child":
        par, prng, out = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, par, _OTLP_CTX_SIZE, False, obs, f"{tag}_par")
        check_mem_access(st, prng, 32, True, obs, f"{tag}_prng")
        check_mem_access(st, out, _OTLP_CTX_SIZE, True, obs, f"{tag}_out")
        rv = z3.BitVec(f"dc_{tag}", 64)
        tlo = z3.BitVec(f"ctlo_{tag}", 64)
        thi = z3.BitVec(f"cthi_{tag}", 64)
        sid = z3.BitVec(f"csid_{tag}", 64)
        flg = z3.BitVec(f"cflg_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And((tlo | thi) != bv64(0), sid != bv64(0), z3.ULE(flg, bv64(0xFF))),
                ),
            )
        )
        st.mem = st.mem.store(out + bv64(0), tlo, 8)
        st.mem = st.mem.store(out + bv64(8), thi, 8)
        st.mem = st.mem.store(out + bv64(16), sid, 8)
        st.mem = st.mem.store(out + bv64(24), flg, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_valid_name":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_nm")
        rv = z3.BitVec(f"vn_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_json_write_ids":
        spn, dst, dcap, po = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, spn, _OTLP_SPAN_SIZE, False, obs, f"{tag}_spn")
        _check_slice(st, dst, dcap, True, obs, f"{tag}_dst")
        check_mem_access(st, po, 8, True, obs, f"{tag}_po")
        rv = z3.BitVec(f"ji_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_BOUNDS)))
        st.mem = st.mem.store(po, bv64(108), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_u64_to_dec":
        dst = st.regs[1]
        _check_slice(st, dst, bv64(20), True, obs, f"{tag}_d")
        rv = z3.BitVec(f"u64d_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(20))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_otlp_json_write_times":
        spn, dst, dcap, lo = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, spn, _OTLP_SPAN_SIZE, False, obs, f"{tag}_spn")
        _check_slice(st, dst, dcap, True, obs, f"{tag}_dst")
        check_mem_access(st, lo, 8, True, obs, f"{tag}_lo")
        rv = z3.BitVec(f"jt_{tag}", 64)
        ol = z3.BitVec(f"jtl_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
                z3.Implies(rv == bv64(_MAKO_OK), z3.ULE(ol, dcap)),
            )
        )
        st.mem = st.mem.store(lo, ol, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise AssertionError(f"Unexpected call target in otlp.S: {target}")


# 1. mako_otlp_lhex_nibble
def _lhex_spec(c: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        z3.ULT(c - bv64(ord("0")), bv64(10)),
        c - bv64(ord("0")),
        z3.If(
            z3.ULT(c - bv64(ord("a")), bv64(6)),
            (c - bv64(ord("a"))) + bv64(10),
            bv64(_MAKO_ERR_INVALID),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_otlp_lhex_nibble",
        postcond=lambda e, r: z3.And(
            r.regs[0] == _lhex_spec(e.regs[0]),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 2. mako_otlp_lhex_decode
register_spec(
    ProofSpec(
        name="mako_otlp_lhex_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(64), True)),
            st.regions.append(MemRegion("src", bv64(_BUF_A), bv64(128), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(64)),
        ),
        loops=[
            LoopInvariant(
                label=".Lotlp_ld_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            )
        ],
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
    )
)

# 3. mako_otlp_ctx_is_valid
register_spec(
    ProofSpec(
        name="mako_otlp_ctx_is_valid",
        setup=lambda st: st.regions.append(
            MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)
        ),
        precond=lambda st: st.regs[0] == bv64(_CTX_BASE),
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            r.regs[0]
            == z3.If(
                z3.And(
                    (load_le(e.mem, e.regs[0], 8) | load_le(e.mem, e.regs[0] + bv64(8), 8))
                    != bv64(0),
                    load_le(e.mem, e.regs[0] + bv64(16), 8) != bv64(0),
                    z3.ULE(load_le(e.mem, e.regs[0] + bv64(24), 8), bv64(0xFF)),
                ),
                bv64(1),
                bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 4. mako_otlp_ctx_eq
register_spec(
    ProofSpec(
        name="mako_otlp_ctx_eq",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)),
            st.regions.append(MemRegion("b", bv64(_CTX2_BASE), bv64(_OTLP_CTX_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CTX_BASE),
            st.regs[1] == bv64(_CTX2_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            r.regs[0]
            == z3.If(
                z3.And(
                    load_le(e.mem, e.regs[0], 8) == load_le(e.mem, e.regs[1], 8),
                    load_le(e.mem, e.regs[0] + bv64(8), 8)
                    == load_le(e.mem, e.regs[1] + bv64(8), 8),
                    load_le(e.mem, e.regs[0] + bv64(16), 8)
                    == load_le(e.mem, e.regs[1] + bv64(16), 8),
                    load_le(e.mem, e.regs[0] + bv64(24), 8)
                    == load_le(e.mem, e.regs[1] + bv64(24), 8),
                ),
                bv64(1),
                bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 5. mako_otlp_trim_ws
register_spec(
    ProofSpec(
        name="mako_otlp_trim_ws",
        setup=lambda st: (
            st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("so", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("to", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lotlp_tw_lead",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[5] == e.regs[1],
                    z3.ULE(st.regs[4], st.regs[5]),
                ),
                variant=lambda e, st: st.regs[5] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lotlp_tw_trail",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[4], st.regs[5]),
                    z3.ULE(st.regs[5], e.regs[1]),
                ),
                variant=lambda e, st: st.regs[5] - st.regs[4],
            ),
        ],
        postcond=lambda e, r: z3.And(
            z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[2], 8) + load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
    )
)

# 6. mako_otlp_check_seps
register_spec(
    ProofSpec(
        name="mako_otlp_check_seps",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            z3.ULE(st.regs[2], bv64(0xFF)),
        ),
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(e.regs[2] == bv64(0xFF), r.regs[0] == bv64(0)),
            z3.Implies(z3.ULT(e.regs[1], bv64(_OTLP_TP_LEN)), r.regs[0] == bv64(0)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 7. mako_otlp_parse_traceparent
register_spec(
    ProofSpec(
        name="mako_otlp_parse_traceparent",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("out", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_CTX_BASE),
        ),
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_otlp_call_handler,
    )
)

# 8. mako_otlp_format_traceparent
register_spec(
    ProofSpec(
        name="mako_otlp_format_traceparent",
        setup=lambda st: (
            st.regions.append(MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("ol", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CTX_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, e.regs[3], 8) == bv64(_OTLP_TP_LEN),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 9. mako_otlp_write_http_hdr
register_spec(
    ProofSpec(
        name="mako_otlp_write_http_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("ol", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CTX_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, e.regs[3], 8) == bv64(_OTLP_HDR_LEN),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 10. mako_otlp_ctx_is_sampled
register_spec(
    ProofSpec(
        name="mako_otlp_ctx_is_sampled",
        setup=lambda st: st.regions.append(
            MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)
        ),
        precond=lambda st: st.regs[0] == bv64(_CTX_BASE),
        postcond=lambda e, r: z3.And(
            r.regs[0] == (load_le(e.mem, e.regs[0] + bv64(_OTLP_CTX_FLAGS), 8) & bv64(1)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 11. mako_otlp_ctx_set_sampled
register_spec(
    ProofSpec(
        name="mako_otlp_ctx_set_sampled",
        setup=lambda st: st.regions.append(
            MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_CTX_BASE),
        postcond=lambda e, r: z3.And(
            z3.ULE(load_le(r.mem, e.regs[0] + bv64(_OTLP_CTX_FLAGS), 8), bv64(0xFF)),
            (load_le(r.mem, e.regs[0] + bv64(_OTLP_CTX_FLAGS), 8) & bv64(1))
            == z3.If(e.regs[1] != bv64(0), bv64(1), bv64(0)),
        ),
    )
)

# 12. mako_otlp_nonzero_span_id (universal non-zero + distinct-from-parent theorem!)
register_spec(
    ProofSpec(
        name="mako_otlp_nonzero_span_id",
        postcond=lambda e, r: z3.And(
            r.regs[0] != bv64(0),
            r.regs[0] != e.regs[1],
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 13. mako_otlp_new_root
register_spec(
    ProofSpec(
        name="mako_otlp_new_root",
        setup=lambda st: (
            st.regions.append(MemRegion("prng", bv64(_PRNG_BASE), bv64(32), True)),
            st.regions.append(MemRegion("out", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_PRNG_BASE),
            st.regs[2] == bv64(_CTX_BASE),
        ),
        postcond=lambda e, r: z3.And(
            (load_le(r.mem, e.regs[2], 8) | load_le(r.mem, e.regs[2] + bv64(8), 8)) != bv64(0),
            load_le(r.mem, e.regs[2] + bv64(16), 8) != bv64(0),
            z3.ULE(load_le(r.mem, e.regs[2] + bv64(24), 8), bv64(0xFF)),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 14. mako_otlp_derive_child
register_spec(
    ProofSpec(
        name="mako_otlp_derive_child",
        setup=lambda st: (
            st.regions.append(MemRegion("par", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)),
            st.regions.append(MemRegion("prng", bv64(_PRNG_BASE), bv64(32), True)),
            st.regions.append(MemRegion("out", bv64(_CTX2_BASE), bv64(_OTLP_CTX_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CTX_BASE),
            st.regs[1] == bv64(_PRNG_BASE),
            st.regs[2] == bv64(_CTX2_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    load_le(r.mem, e.regs[2], 8) == load_le(e.mem, e.regs[0], 8),
                    load_le(r.mem, e.regs[2] + bv64(8), 8)
                    == load_le(e.mem, e.regs[0] + bv64(8), 8),
                    load_le(r.mem, e.regs[2] + bv64(16), 8) != bv64(0),
                    load_le(r.mem, e.regs[2] + bv64(16), 8)
                    != load_le(e.mem, e.regs[0] + bv64(16), 8),
                    load_le(r.mem, e.regs[2] + bv64(24), 8)
                    == load_le(e.mem, e.regs[0] + bv64(24), 8),
                ),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 15. mako_otlp_span_start
register_spec(
    ProofSpec(
        name="mako_otlp_span_start",
        setup=lambda st: (
            st.regions.append(MemRegion("par", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), False)),
            st.regions.append(MemRegion("prng", bv64(_PRNG_BASE), bv64(32), True)),
            st.regions.append(MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_CTX_BASE)),
            st.regs[1] == bv64(_PRNG_BASE),
            st.regs[4] == bv64(_SPAN_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    load_le(r.mem, e.regs[4] + bv64(_OTLP_SPAN_START_NS), 8) == e.regs[2],
                    load_le(r.mem, e.regs[4] + bv64(_OTLP_SPAN_END_NS), 8) == e.regs[2],
                    load_le(r.mem, e.regs[4] + bv64(_OTLP_SPAN_STATUS), 8) == bv64(0),
                ),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 16. mako_otlp_span_end
register_spec(
    ProofSpec(
        name="mako_otlp_span_end",
        setup=lambda st: st.regions.append(
            MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_SPAN_BASE),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(
                        load_le(r.mem, e.regs[0] + bv64(_OTLP_SPAN_END_NS), 8),
                        load_le(e.mem, e.regs[0] + bv64(_OTLP_SPAN_START_NS), 8),
                    ),
                    load_le(r.mem, e.regs[0] + bv64(_OTLP_SPAN_STATUS), 8) == e.regs[2],
                ),
            ),
        ),
    )
)

# 17. mako_otlp_span_duration_ns
register_spec(
    ProofSpec(
        name="mako_otlp_span_duration_ns",
        setup=lambda st: st.regions.append(
            MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), False)
        ),
        precond=lambda st: st.regs[0] == bv64(_SPAN_BASE),
        postcond=lambda e, r: z3.And(
            r.regs[0]
            == z3.If(
                z3.UGE(
                    load_le(e.mem, e.regs[0] + bv64(_OTLP_SPAN_END_NS), 8),
                    load_le(e.mem, e.regs[0] + bv64(_OTLP_SPAN_START_NS), 8),
                ),
                load_le(e.mem, e.regs[0] + bv64(_OTLP_SPAN_END_NS), 8)
                - load_le(e.mem, e.regs[0] + bv64(_OTLP_SPAN_START_NS), 8),
                bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 18. mako_otlp_span_to_ctx
register_spec(
    ProofSpec(
        name="mako_otlp_span_to_ctx",
        setup=lambda st: (
            st.regions.append(MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), False)),
            st.regions.append(MemRegion("ctx", bv64(_CTX_BASE), bv64(_OTLP_CTX_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SPAN_BASE),
            st.regs[1] == bv64(_CTX_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    (load_le(r.mem, e.regs[1], 8) | load_le(r.mem, e.regs[1] + bv64(8), 8))
                    != bv64(0),
                    load_le(r.mem, e.regs[1] + bv64(16), 8) != bv64(0),
                    z3.ULE(load_le(r.mem, e.regs[1] + bv64(24), 8), bv64(0xFF)),
                ),
            ),
        ),
    )
)

# 19. mako_otlp_valid_tracestate
register_spec(
    ProofSpec(
        name="mako_otlp_valid_tracestate",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lotlp_vts_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(e.regs[1], bv64(_OTLP_MAX_TS)),
                    z3.ULE(st.regs[2], e.regs[1]),
                    z3.ULT(st.regs[3], bv64(32)),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(z3.UGT(e.regs[1], bv64(_OTLP_MAX_TS)), r.regs[0] == bv64(0)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 20a. mako_otlp_valid_name
register_spec(
    ProofSpec(
        name="mako_otlp_valid_name",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lotlp_vn_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(_OTLP_MAX_NAME)),
                    z3.ULE(st.regs[2], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(
                z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(_OTLP_MAX_NAME))),
                r.regs[0] == bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 20b. mako_otlp_json_write_ids
register_spec(
    ProofSpec(
        name="mako_otlp_json_write_ids",
        setup=lambda st: (
            st.regions.append(MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("po", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SPAN_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, e.regs[3], 8) == bv64(108),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 20c. mako_otlp_json_write_times
register_spec(
    ProofSpec(
        name="mako_otlp_json_write_times",
        setup=lambda st: (
            st.regions.append(MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("lo", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SPAN_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)

# 20d. mako_otlp_span_write_json
register_spec(
    ProofSpec(
        name="mako_otlp_span_write_json",
        setup=lambda st: (
            st.regions.append(MemRegion("spn", bv64(_SPAN_BASE), bv64(_OTLP_SPAN_SIZE), False)),
            st.regions.append(MemRegion("nm", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("ol", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SPAN_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_DST_BASE),
            z3.ULE(st.regs[4], bv64(_CAP)),
            st.regs[5] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[4]),
            ),
        ),
        call_handler=_otlp_call_handler,
    )
)
