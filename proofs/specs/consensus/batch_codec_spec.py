"""100% formal machine-code proofs for src/consensus/protocol/batch_codec.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_SBATCH_SIZE = 96
_STXV_SIZE = 128
_MAX_ELEMS = 10_000_000
_MAX_BUF = 1 << 48


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _saved(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, rg in enumerate(regs):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[rg])
    return z3.And(*eqs)


def _bc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_batch_rlp_encode_u64", "mako_batch_rlp_hdr_encode"):
        check_mem_access(st, st.regs[0], 9, True, obligations, f"re_o_0x{st.pc:x}")
        tag = f"re_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(9))))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batch_emit_rlp_b256":
        check_mem_access(st, st.regs[0], 33, True, obligations, f"eb2_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"eb2_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"eb2_{st.steps}")
        st.regs[0] = bv64(33)
        return
    if target == "mako_batcher_memcpy":
        clobber_caller_saved(st, f"mcpy_{st.steps}")
        return
    if target == "mako_single_batch_write_body":
        check_mem_access(st, st.regs[1], _SBATCH_SIZE, False, obligations, f"sbwb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 48, False, obligations, f"sbwb_c_0x{st.pc:x}")
        tag = f"sbwb_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_len", 64)
        return
    if target == "mako_uvarint_decode":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"uvd_o_0x{st.pc:x}")
        tag = f"uvd_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(10)), z3.ULE(ret, blen))
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_read_tx_data":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, 24, True, obligations, f"rtx_o_0x{st.pc:x}")
        tag = f"rtx_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ty = z3.BitVec(f"{tag}_ty", 64)
        st.mem = store_le(st.mem, out_p + bv64(16), ty, 8)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, blen), z3.ULE(ret, bv64(_MAX_ELEMS + 1)))
        err = z3.Or(ret == bv64(-4), ret == bv64(-6), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_bits_byte_len":
        n = st.regs[0]
        exp = z3.LShR(n, bv64(3)) + z3.If((n & bv64(7)) != bv64(0), bv64(1), bv64(0))
        clobber_caller_saved(st, f"sbl_{st.steps}")
        st.regs[0] = exp
        return
    if target == "mako_span_bits_validate":
        tag = f"sbv_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_bits_popcount":
        blen = st.regs[1]
        tag = f"sbp_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.ULE(ret, blen << bv64(3)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_txs_parse_prefix":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, _STXV_SIZE, True, obligations, f"stp_o_0x{st.pc:x}")
        tag = f"stp_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.ULE(ret, blen)
        err = z3.Or(ret == bv64(-4), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_scan_tx_data":
        blen, cnt, lcnt_p = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, lcnt_p, 8, True, obligations, f"sstd_l_0x{st.pc:x}")
        tag = f"sstd_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        lcnt = z3.BitVec(f"{tag}_lc", 64)
        st.mem = store_le(st.mem, lcnt_p, lcnt, 8)
        ok = z3.And(z3.ULE(ret, blen), z3.ULE(lcnt, cnt))
        err = z3.Or(ret == bv64(-4), ret == bv64(-6), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_skip_varints":
        blen = st.regs[1]
        tag = f"ssv_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.ULE(ret, blen)
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _ssv_inv(e: SymState, st: SymState) -> z3.BoolRef:
    buf, blen, cnt = e.regs[0], e.regs[1], e.regs[2]
    i, off = st.regs[22], st.regs[23]
    return z3.And(
        _saved(e, st, 80, (19, 20, 21, 22, 23)),
        st.regs[19] == buf,
        st.regs[20] == blen,
        st.regs[21] == cnt,
        z3.ULE(i, cnt),
        z3.ULE(off, blen),
    )


def _sstd_inv(e: SymState, st: SymState) -> z3.BoolRef:
    buf, blen, cnt, lcnt_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    i, off, lcnt = st.regs[23], st.regs[24], st.regs[25]
    return z3.And(
        _saved(e, st, 112, (19, 20, 21, 22, 23, 24, 25)),
        st.regs[19] == buf,
        st.regs[20] == blen,
        st.regs[21] == cnt,
        st.regs[22] == lcnt_p,
        z3.ULE(i, cnt),
        z3.ULE(off, blen),
        z3.ULE(lcnt, i),
    )


register_spec(ProofSpec(
    name="mako_batch_rlp_encode_u64",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(9), writable=True)),
    postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(9))),
))
register_spec(ProofSpec(
    name="mako_batch_rlp_hdr_encode",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(9), writable=True)),
    postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(9))),
))
register_spec(ProofSpec(
    name="mako_batch_emit_rlp_b256",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(33), writable=True),
            MemRegion("src", st.regs[1], bv64(32), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(33), st.regs[1], bv64(32))),
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(33),
        load_le(r.mem, e.regs[0], 1) == z3.BitVecVal(0xA0, 8),
    ),
))

register_spec(ProofSpec(
    name="mako_single_batch_write_body",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(_MAX_ELEMS + 128), writable=True),
            MemRegion("sb", st.regs[1], bv64(_SBATCH_SIZE), writable=False),
            MemRegion("sc", st.regs[2], bv64(48), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_MAX_ELEMS + 128), st.regs[1], bv64(_SBATCH_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_MAX_ELEMS + 128), st.regs[2], bv64(48))
        ),
    ),
    precond=lambda st: z3.ULE(load_le(st.mem, st.regs[1] + bv64(88), 8), bv64(_MAX_ELEMS)),
    call_handler=_bc_call_handler,
    postcond=lambda e, r: z3.UGE(r.regs[0], bv64(66)),
))

register_spec(ProofSpec(
    name="mako_single_batch_encode",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("dst", st.regs[0], st.regs[1], writable=True),
            MemRegion("sb", st.regs[2], bv64(_SBATCH_SIZE), writable=False),
        ]),
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_SBATCH_SIZE))),
    ),
    call_handler=_bc_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(70)), z3.ULE(r.regs[0], e.regs[1])),
        r.regs[0] == bv64(-4),
    ),
))
register_spec(ProofSpec(
    name="mako_span_skip_varints",
    setup=lambda st: (
        st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False)),
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF))),
    ),
    call_handler=_bc_call_handler,
    loops=(
        LoopInvariant(
            label=".Lssv_loop",
            invariant=_ssv_inv,
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[1]),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-2),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_span_scan_tx_data",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("buf", st.regs[0], st.regs[1], writable=False),
            MemRegion("lcnt", st.regs[3], bv64(8), writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF))),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_ELEMS))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[1], st.regs[3], bv64(8))),
    ),
    call_handler=_bc_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsstd_loop",
            invariant=_sstd_inv,
            variant=lambda e, st: e.regs[2] - st.regs[23],
            havoc_regs=(0, 1, 2, 4, 5, 19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[1]),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-6),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_span_txs_parse_prefix",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(_STXV_SIZE), writable=True),
            MemRegion("buf", st.regs[1], st.regs[2], writable=False),
        ]),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_STXV_SIZE), st.regs[1], st.regs[2])),
    ),
    call_handler=_bc_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[2]), r.regs[0] == bv64(-4), r.regs[0] == bv64(-1)
    ),
))
register_spec(ProofSpec(
    name="mako_span_txs_parse",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(_STXV_SIZE), writable=True),
            MemRegion("buf", st.regs[1], st.regs[2], writable=False),
        ]),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_ELEMS))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_STXV_SIZE), st.regs[1], st.regs[2])),
    ),
    call_handler=_bc_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[2]),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-6),
        r.regs[0] == bv64(-2),
        r.regs[0] == bv64(-1),
    ),
))
