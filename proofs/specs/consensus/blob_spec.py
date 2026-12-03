"""100% formal machine-code proofs for src/consensus/derive/blob.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BYTES_PER_BLOB = 131072
_BLOB_MAX_DATA = 130044
_BLOB_RAW_SIZE = 130048
_PROBE_K = z3.BitVec("blob_zero_probe_k", 64)


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _setup_fe_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(31), writable=True),
        MemRegion("fe", st.regs[1], bv64(32), writable=False),
    ])


def _post_fe_dec(e: SymState, r: SymState) -> z3.BoolRef:
    dst, fe = e.regs[0], e.regs[1]
    b0 = load_le(e.mem, fe, 1)
    bad = (b0 & z3.BitVecVal(0xC0, 8)) != z3.BitVecVal(0, 8)
    copied = z3.And(
        load_le(r.mem, dst + bv64(0), 8) == load_le(e.mem, fe + bv64(1), 8),
        load_le(r.mem, dst + bv64(8), 8) == load_le(e.mem, fe + bv64(9), 8),
        load_le(r.mem, dst + bv64(16), 8) == load_le(e.mem, fe + bv64(17), 8),
        load_le(r.mem, dst + bv64(24), 4) == load_le(e.mem, fe + bv64(25), 4),
        load_le(r.mem, dst + bv64(28), 2) == load_le(e.mem, fe + bv64(29), 2),
        load_le(r.mem, dst + bv64(30), 1) == load_le(e.mem, fe + bv64(31), 1),
    )
    return z3.If(
        bad,
        r.regs[0] == bv64(-1),
        z3.And(r.regs[0] == z3.ZeroExt(56, b0), z3.ULE(r.regs[0], bv64(63)), copied),
    )


def _setup_fe_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("fe", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[2], bv64(31), writable=False),
    ])


def _post_fe_enc(e: SymState, r: SymState) -> z3.BoolRef:
    fe, eb, src = e.regs[0], e.regs[1], e.regs[2]
    b0 = z3.Extract(7, 0, eb) & z3.BitVecVal(0x3F, 8)
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, fe, 1) == b0,
        (load_le(r.mem, fe, 1) & z3.BitVecVal(0xC0, 8)) == z3.BitVecVal(0, 8),
        load_le(r.mem, fe + bv64(1), 8) == load_le(e.mem, src + bv64(0), 8),
        load_le(r.mem, fe + bv64(9), 8) == load_le(e.mem, src + bv64(8), 8),
        load_le(r.mem, fe + bv64(17), 8) == load_le(e.mem, src + bv64(16), 8),
        load_le(r.mem, fe + bv64(25), 4) == load_le(e.mem, src + bv64(24), 4),
        load_le(r.mem, fe + bv64(29), 2) == load_le(e.mem, src + bv64(28), 2),
        load_le(r.mem, fe + bv64(31), 1) == load_le(e.mem, src + bv64(30), 1),
    )


def _post_reassemble3(e: SymState, r: SymState) -> z3.BoolRef:
    out, e0, e1, e2, e3 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    x = z3.Extract(7, 0, (e0 & bv64(0x3F)) | ((e1 & bv64(0x30)) << bv64(2)))
    y = z3.Extract(7, 0, (e1 & bv64(0x0F)) | ((e3 & bv64(0x0F)) << bv64(4)))
    z = z3.Extract(7, 0, (e2 & bv64(0x3F)) | ((e3 & bv64(0x30)) << bv64(2)))
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, out + bv64(31), 1) == x,
        load_le(r.mem, out + bv64(63), 1) == y,
        load_le(r.mem, out + bv64(95), 1) == z,
    )


def _blob_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_blob_decode_fe":
        check_mem_access(st, st.regs[0], 31, True, obligations, f"bdfe_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bdfe_src_0x{st.pc:x}")
        tag = f"bdfe_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(z3.ULE(ret, bv64(63)), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_blob_encode_fe":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"befe_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 31, False, obligations, f"befe_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"befe_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_blob_reassemble3":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"bre3_dst_0x{st.pc:x}")
        clobber_caller_saved(st, f"bre3_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_blob_decode_round":
        check_mem_access(st, st.regs[0], 127, True, obligations, f"bdr_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"bdr_src_0x{st.pc:x}")
        tag = f"bdr_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_blob_check_zeros":
        tag = f"bcz_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _bcz_inv(e: SymState, st: SymState) -> z3.BoolRef:
    buf, blen, idx = e.regs[0], e.regs[1], st.regs[2]
    return z3.And(
        st.regs[0] == buf,
        st.regs[1] == blen,
        z3.ULE(idx, blen),
        st.mem.eq_mem(e.mem),
        z3.Implies(z3.ULT(_PROBE_K, idx), load_le(e.mem, buf + _PROBE_K, 1) == z3.BitVecVal(0, 8)),
    )


def _post_bcz(e: SymState, r: SymState) -> z3.BoolRef:
    buf, blen, ret = e.regs[0], e.regs[1], r.regs[0]
    return z3.And(
        r.mem.eq_mem(e.mem),
        z3.Or(ret == bv64(0), ret == bv64(-1)),
        z3.Implies(
            z3.And(ret == bv64(0), z3.ULT(_PROBE_K, blen)),
            load_le(e.mem, buf + _PROBE_K, 1) == z3.BitVecVal(0, 8),
        ),
    )


def _saved64(e: SymState, st: SymState) -> z3.BoolRef:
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


def _bd_inv(e: SymState, st: SymState) -> z3.BoolRef:
    out_raw, cap, blob = e.regs[0], e.regs[1], e.regs[2]
    out_pos, in_pos = st.regs[23], st.regs[24]
    length, target = st.regs[21], st.regs[22]
    # Exact round invariant: in_pos = r * 128, out_pos = r * 127, r <= 1024.
    r_idx = z3.LShR(in_pos, bv64(7))
    return z3.And(
        _saved64(e, st),
        st.regs[19] == out_raw,
        st.regs[20] == blob,
        z3.UGE(cap, bv64(_BLOB_RAW_SIZE)),
        z3.ULE(length, bv64(_BLOB_MAX_DATA)),
        target == length + bv64(4),
        z3.Extract(6, 0, in_pos) == z3.BitVecVal(0, 7),
        z3.ULE(r_idx, bv64(1024)),
        out_pos == r_idx * bv64(127),
        z3.Implies(z3.ULT(out_pos, target), z3.ULT(r_idx, bv64(1024))),
    )


def _setup_blob_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_raw", st.regs[0], st.regs[1], writable=True),
        MemRegion("blob", st.regs[2], bv64(_BYTES_PER_BLOB), writable=False),
    ])


def _pre_blob_decode(st: SymState) -> z3.BoolRef:
    return _disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_BYTES_PER_BLOB))


def _post_blob_decode(e: SymState, r: SymState) -> z3.BoolRef:
    ret = r.regs[0]
    ok = z3.ULE(ret, bv64(_BLOB_MAX_DATA))
    err = z3.Or(ret == bv64(-4), ret == bv64(-1))
    return z3.Or(ok, err)


register_spec(ProofSpec(
    name="mako_blob_decode_fe",
    setup=_setup_fe_dec,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(31), st.regs[1], bv64(32)),
    postcond=_post_fe_dec,
))
register_spec(ProofSpec(
    name="mako_blob_encode_fe",
    setup=_setup_fe_enc,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(32), st.regs[2], bv64(31)),
    postcond=_post_fe_enc,
))
register_spec(ProofSpec(
    name="mako_blob_reassemble3",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(127), writable=True)),
    postcond=_post_reassemble3,
))
register_spec(ProofSpec(
    name="mako_blob_decode_round",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(127), writable=True),
        MemRegion("blob", st.regs[1], bv64(128), writable=False),
    ]),
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(127), st.regs[1], bv64(128)),
    call_handler=_blob_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
))
register_spec(ProofSpec(
    name="mako_blob_encode_round",
    setup=lambda st: st.regions.extend([
        MemRegion("blob", st.regs[0], bv64(128), writable=True),
        MemRegion("inp", st.regs[1], bv64(127), writable=False),
    ]),
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(128), st.regs[1], bv64(127)),
    call_handler=_blob_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_blob_check_zeros",
    setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False)),
    loops=(
        LoopInvariant(
            label=".Lbcz_loop",
            invariant=_bcz_inv,
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
        ),
    ),
    postcond=_post_bcz,
))
register_spec(ProofSpec(
    name="mako_blob_decode",
    setup=_setup_blob_decode,
    precond=_pre_blob_decode,
    call_handler=_blob_call_handler,
    loops=(
        LoopInvariant(
            label=".Lbd_loop",
            invariant=_bd_inv,
            variant=lambda e, st: bv64(_BYTES_PER_BLOB) - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_blob_decode,
))
