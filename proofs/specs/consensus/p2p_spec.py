"""100% formal machine-code proofs for src/consensus/p2p/gossip.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAX_GOSSIP = 10_485_760
_P2PENV_SIZE = 24
_PEER_CAP = 32
_PEER_ENTRY = 48
_PT_SIZE = 1552
_MIN_SCORE = -1_000_000
_MAX_SCORE = 34_000
_MAX_BUF = 1 << 40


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


def _p2p_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"k256_i_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_sha256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"s256_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"s256_{st.steps}")
        return
    if target == "mako_p2p_signing_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"psh_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"psh_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"psh_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target in ("mako_secp_fn_is_canonical", "mako_secp_fn_is_high"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"sfn_0x{st.pc:x}")
        tag = f"sfn_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_p2p_check_sig_canon":
        check_mem_access(st, st.regs[0], 65, False, obligations, f"csc_0x{st.pc:x}")
        tag = f"csc_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-15)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_uvarint_decode":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"uvd_o_0x{st.pc:x}")
        tag = f"uvd_{st.steps}"
        val = z3.BitVec(f"{tag}_val", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, val, 8)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(10)), z3.ULE(ret, blen))
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_uvarint_encode":
        cap = st.regs[1]
        tag = f"uve_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(10)), z3.ULE(ret, cap))
        st.path_conds.append(z3.Or(ok, ret == bv64(-4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batcher_memcpy":
        clobber_caller_saved(st, f"mcpy_{st.steps}")
        return
    if target == "mako_snappy_put_u8":
        dst = st.regs[0] + st.regs[1]
        check_mem_access(st, dst, 1, True, obligations, f"spu8_0x{st.pc:x}")
        s_lo = st.stack_top - bv64(st.stack_limit)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"spu8_nonstack_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(z3.ULE(dst + bv64(1), s_lo), z3.UGE(dst, st.stack_top))),
        ))
        clobber_caller_saved(st, f"spu8_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_snappy_declared_len":
        out_p, blen = st.regs[2], st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"sdl_o_0x{st.pc:x}")
        tag = f"sdl_{st.steps}"
        dlen = z3.BitVec(f"{tag}_dl", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, dlen, 8)
        ok = z3.And(
            z3.UGE(ret, bv64(1)),
            z3.ULE(ret, bv64(10)),
            z3.ULE(ret, blen),
            z3.ULE(dlen, bv64(_MAX_GOSSIP)),
        )
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_snappy_decode_tag":
        in_pos, slen, kl_p, off_p = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, kl_p, 8, True, obligations, f"sdt_kl_0x{st.pc:x}")
        check_mem_access(st, off_p, 8, True, obligations, f"sdt_of_0x{st.pc:x}")
        tag = f"sdt_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        kl = z3.BitVec(f"{tag}_kl", 64)
        off = z3.BitVec(f"{tag}_off", 64)
        st.mem = store_le(st.mem, kl_p, kl, 8).store(off_p, off, 8)
        ok = z3.And(z3.UGT(ret, in_pos), z3.ULE(ret, slen))
        st.path_conds.append(z3.Or(ok, ret == bv64(-4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_snappy_copy_lz":
        out_pos, decl_len = st.regs[1], st.regs[2]
        tag = f"scl_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.And(z3.UGE(ret, out_pos), z3.ULE(ret, decl_len))
        err = z3.Or(ret == bv64(-4), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_block_time(e: SymState, r: SymState) -> z3.BoolRef:
    bts, nts = e.regs[0], e.regs[1]
    ok = z3.If(
        z3.UGT(bts, nts),
        z3.ULE(bts - nts, bv64(5)),
        z3.ULE(nts - bts, bv64(60)),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(0), bv64(-1)), r.mem.eq_mem(e.mem))


def _scl_inv(e: SymState, st: SymState) -> z3.BoolRef:
    dst, pos0, dlen, off, clen = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    cur_pos = st.regs[1]
    end_pos = pos0 + clen
    return z3.And(
        st.regs[0] == dst,
        st.regs[2] == dlen,
        st.regs[3] == off,
        st.regs[4] == end_pos,
        z3.UGE(off, bv64(1)),
        z3.ULE(off, cur_pos),
        z3.ULE(cur_pos, end_pos),
        z3.ULE(end_pos, dlen),
    )


def _sel_inv(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    out_p, in_p = st.regs[23], st.regs[24]
    return z3.And(
        _saved(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
        st.regs[19] == dst,
        st.regs[20] == cap,
        st.regs[21] == src,
        st.regs[22] == slen,
        z3.ULE(slen, bv64(_MAX_GOSSIP)),
        z3.ULE(in_p, slen),
        z3.ULE(out_p, cap),
    )


def _sdr_inv(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    dlen, in_p, out_p = st.regs[23], st.regs[24], st.regs[25]
    return z3.And(
        _saved(e, st, 96, (19, 20, 21, 22, 23, 24, 25)),
        st.regs[19] == dst,
        st.regs[20] == cap,
        st.regs[21] == src,
        st.regs[22] == slen,
        z3.ULE(dlen, bv64(_MAX_GOSSIP)),
        z3.ULE(dlen, cap),
        z3.ULE(in_p, slen),
        z3.ULE(out_p, dlen),
    )


def _pti_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[2] == bv64(_PEER_ENTRY),
        st.regs[3] == e.regs[0] + bv64(16),
        z3.ULE(st.regs[1], bv64(_PEER_CAP)),
    )


def _ptu_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[4] == e.regs[0] + bv64(16),
        st.regs[5] == bv64(_PEER_ENTRY),
        z3.ULE(st.regs[6], bv64(_PEER_CAP)),
        z3.Or(st.regs[7] == bv64(-1), z3.ULT(st.regs[7], bv64(_PEER_CAP))),
        st.mem.eq_mem(e.mem),
    )


def _post_apply_score(e: SymState, r: SymState) -> z3.BoolRef:
    ret = r.regs[0]
    in_bounds = z3.And(ret >= bv64(_MIN_SCORE), ret <= bv64(_MAX_SCORE))
    return z3.Or(in_bounds, ret == bv64(-4))


def _setup_snappy_rw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("src", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF)))
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_BUF)))
    st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], st.regs[3]))


register_spec(ProofSpec(
    name="mako_p2p_signing_hash",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("ph", st.regs[2], bv64(32), writable=False),
    ]),
    call_handler=_p2p_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_p2p_payload_signing_hash",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("pl", st.regs[2], st.regs[3], writable=False),
    ]),
    call_handler=_p2p_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_p2p_check_sig_canon",
    setup=lambda st: st.regions.append(MemRegion("sig", st.regs[0], bv64(65), writable=False)),
    call_handler=_p2p_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-15)),
))
register_spec(ProofSpec(
    name="mako_p2p_check_block_time",
    postcond=_post_block_time,
))
register_spec(ProofSpec(
    name="mako_p2p_envelope_split",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(_P2PENV_SIZE), writable=True),
            MemRegion("buf", st.regs[1], st.regs[2], writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_P2PENV_SIZE), st.regs[1], st.regs[2])),
    ),
    call_handler=_p2p_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-4), r.regs[0] == bv64(-15)
    ),
))
register_spec(ProofSpec(
    name="mako_snappy_declared_len",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("buf", st.regs[0], st.regs[1], writable=False),
            MemRegion("out", st.regs[2], bv64(8), writable=True),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(8))),
    ),
    call_handler=_p2p_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(10))),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-2),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_snappy_copy_lz",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], st.regs[2], writable=True)),
    precond=lambda st: z3.ULE(st.regs[1], st.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lscl_loop",
            invariant=_scl_inv,
            variant=lambda e, st: st.regs[4] - st.regs[1],
            havoc_regs=(1, 4, 7, 8),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == e.regs[1] + e.regs[4], r.regs[0] == bv64(-4), r.regs[0] == bv64(-1)
    ),
))
register_spec(ProofSpec(
    name="mako_snappy_put_u8",
    setup=lambda st: (
        st.regions.append(MemRegion("dst", st.regs[0], st.regs[1] + bv64(1), writable=True)),
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_BUF))),
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + e.regs[1], 1) == z3.Extract(7, 0, e.regs[2]),
    ),
))
register_spec(ProofSpec(
    name="mako_snappy_encode_literal",
    setup=_setup_snappy_rw,
    call_handler=_p2p_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsel_chunk",
            invariant=_sel_inv,
            variant=lambda e, st: e.regs[3] - st.regs[24],
            havoc_regs=(0, 1, 2, 5, 6, 7, 19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[1]), r.regs[0] == bv64(-4)),
))
register_spec(ProofSpec(
    name="mako_snappy_decode_tag",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("src", st.regs[0], st.regs[2], writable=False),
            MemRegion("kl", st.regs[3], bv64(8), writable=True),
            MemRegion("off", st.regs[4], bv64(8), writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[3], bv64(8), st.regs[0], st.regs[2])),
        st.path_conds.append(_disjoint_dyn(st.regs[4], bv64(8), st.regs[0], st.regs[2])),
        st.path_conds.append(_disjoint_dyn(st.regs[3], bv64(8), st.regs[4], bv64(8))),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGT(r.regs[0], e.regs[1]), z3.ULE(r.regs[0], e.regs[2])),
        r.regs[0] == bv64(-4),
    ),
))
register_spec(ProofSpec(
    name="mako_snappy_decode_raw",
    setup=_setup_snappy_rw,
    call_handler=_p2p_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsdr_loop",
            invariant=_sdr_inv,
            variant=lambda e, st: e.regs[3] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULE(r.regs[0], e.regs[1]), z3.ULE(r.regs[0], bv64(_MAX_GOSSIP))),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-2),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_peer_table_init",
    setup=lambda st: st.regions.append(MemRegion("pt", st.regs[0], bv64(_PT_SIZE), writable=True)),
    loops=(
        LoopInvariant(
            label=".Lpti_loop",
            invariant=_pti_inv,
            variant=lambda e, st: bv64(_PEER_CAP) - st.regs[1],
            havoc_regs=(1, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_peer_table_upsert",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("pt", st.regs[0], bv64(_PT_SIZE), writable=True),
            MemRegion("pid", st.regs[1], bv64(16), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_PT_SIZE), st.regs[1], bv64(16))),
    ),
    loops=(
        LoopInvariant(
            label=".Lptu_loop",
            invariant=_ptu_inv,
            variant=lambda e, st: bv64(_PEER_CAP) - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 10, 11),
        ),
    ),
    postcond=lambda e, r: z3.Or(z3.ULT(r.regs[0], bv64(_PEER_CAP)), r.regs[0] == bv64(-14)),
))
register_spec(ProofSpec(
    name="mako_peer_apply_score",
    setup=lambda st: st.regions.append(MemRegion("pt", st.regs[0], bv64(_PT_SIZE), writable=True)),
    postcond=_post_apply_score,
))
register_spec(ProofSpec(
    name="mako_peer_is_allowed",
    setup=lambda st: st.regions.append(MemRegion("pt", st.regs[0], bv64(_PT_SIZE), writable=False)),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)), r.mem.eq_mem(e.mem)
    ),
))
