"""100% formal machine-code proofs for src/consensus/protocol/batch.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_RLPH_SIZE = 32
_SBATCH_SIZE = 96
_SPFX_SIZE = 56
_STX_SIZE = 24
_SPAN_SIZE = 112
_MAX_ELEMS = 10_000_000
_MAX_BUF = 1 << 60


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _setup_copy(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("src", st.regs[1], bv64(sz), writable=False),
        ])
    return _s


def _post_copy32(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
    )


def _post_copy40(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == load_le(e.mem, e.regs[1] + bv64(32), 8),
    )


def _be_n_spec(mem, buf: z3.BitVecRef, n: int) -> z3.BitVecRef:
    parts = [load_le(mem, buf + bv64(i), 1) for i in range(n)]
    cat = parts[0] if n == 1 else z3.Concat(*parts)
    return z3.ZeroExt(64 - 8 * n, cat) if n < 8 else cat


def _setup_read_be(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))


def _pre_read_be(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(8)))


def _post_read_be(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[1]
    exp = _be_n_spec(e.mem, e.regs[0], 8)
    for k in range(7, 0, -1):
        exp = z3.If(n == bv64(k), _be_n_spec(e.mem, e.regs[0], k), exp)
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _setup_rlp_hdr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_RLPH_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_rlp_hdr(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_RLPH_SIZE), st.regs[1], st.regs[2]),
    )


def _post_rlp_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf, blen = e.regs[0], e.regs[1], e.regs[2]
    ret = r.regs[0]
    pptr = load_le(r.mem, out + bv64(0), 8)
    plen = load_le(r.mem, out + bv64(8), 8)
    hlen = load_le(r.mem, out + bv64(16), 8)
    is_list = load_le(r.mem, out + bv64(24), 8)
    ok_props = z3.And(
        z3.UGE(ret, bv64(1)),
        z3.ULE(ret, blen),
        z3.ULE(hlen, bv64(9)),
        pptr == buf + hlen,
        ret == hlen + plen,
        z3.ULE(hlen, ret),
        z3.ULE(plen, blen),
        z3.Or(is_list == bv64(0), is_list == bv64(1)),
    )
    err_props = z3.Or(ret == bv64(-4), ret == bv64(-6))
    return z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok_props, err_props))


def _setup_rlp_u64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(8), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_rlp_u64(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(8), st.regs[1], st.regs[2]),
    )


def _post_rlp_u64(e: SymState, r: SymState) -> z3.BoolRef:
    blen = e.regs[2]
    ret = r.regs[0]
    ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(9)), z3.ULE(ret, blen))
    err = z3.Or(ret == bv64(-4), ret == bv64(-5), ret == bv64(-6))
    return z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok, err))


def _batch_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_batch_copy32":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"c32_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c32_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"c32_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_batch_copy40":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"c40_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, False, obligations, f"c40_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"c40_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_batch_store_u64":
        dst = st.regs[0]
        check_mem_access(st, dst, 8, True, obligations, f"su64_dst_0x{st.pc:x}")
        # Explicitly verify dst is outside the caller stack frame so saved frame stays untouched.
        s_lo = st.stack_top - bv64(st.stack_limit)
        obligations.append((
            f"su64_nonstack_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(z3.ULE(dst + bv64(8), s_lo), z3.UGE(dst, st.stack_top))),
        ))
        clobber_caller_saved(st, f"su64_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_batch_rlp_hdr":
        out_p, buf_p, blen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, _RLPH_SIZE, True, obligations, f"rh_out_0x{st.pc:x}")
        obligations.append(
            (f"rh_blen_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(blen, bv64(_MAX_BUF))))
        )
        tag = f"rh_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        plen = z3.BitVec(f"{tag}_plen", 64)
        hlen = z3.BitVec(f"{tag}_hlen", 64)
        isl = z3.BitVec(f"{tag}_isl", 64)
        st.mem = (
            store_le(st.mem, out_p + bv64(0), buf_p + hlen, 8)
            .store(out_p + bv64(8), plen, 8)
            .store(out_p + bv64(16), hlen, 8)
            .store(out_p + bv64(24), isl, 8)
        )
        ok = z3.And(
            z3.UGE(ret, bv64(1)),
            z3.ULE(ret, blen),
            z3.ULE(hlen, bv64(9)),
            ret == hlen + plen,
            z3.ULE(hlen, ret),
            z3.ULE(plen, blen),
            z3.Or(isl == bv64(0), isl == bv64(1)),
        )
        err = z3.Or(ret == bv64(-4), ret == bv64(-6))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batch_rlp_u64":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"ru_out_0x{st.pc:x}")
        tag = f"ru_{st.steps}"
        val = z3.BitVec(f"{tag}_val", 64)
        ret = z3.BitVec(f"{tag}_ret", 64)
        st.mem = store_le(st.mem, out_p, val, 8)
        ok = z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(9)), z3.ULE(ret, blen))
        err = z3.Or(ret == bv64(-4), ret == bv64(-5), ret == bv64(-6))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_uvarint_decode":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"uvd_out_0x{st.pc:x}")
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
    if target == "mako_span_prefix_decode":
        out_p, blen = st.regs[0], st.regs[2]
        check_mem_access(st, out_p, _SPFX_SIZE, True, obligations, f"spd_out_0x{st.pc:x}")
        tag = f"spd_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        ok = z3.And(z3.UGE(ret, bv64(42)), z3.ULE(ret, bv64(60)), z3.ULE(ret, blen))
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_parse_meta":
        out_p, buf_p, blen, max_b = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, out_p, _SPAN_SIZE, True, obligations, f"spm_out_0x{st.pc:x}")
        tag = f"spm_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        bcnt = z3.BitVec(f"{tag}_bcnt", 64)
        st.mem = store_le(st.mem, out_p + bv64(56), bcnt, 8)
        ok = z3.And(
            z3.UGE(ret, bv64(44)),
            z3.ULE(ret, blen),
            z3.UGE(bcnt, bv64(1)),
            z3.ULE(bcnt, max_b),
            z3.ULE(bcnt, bv64(_MAX_ELEMS)),
        )
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1), ret == bv64(-14))
        st.path_conds.append(z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok, err)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_span_decode_tx_counts":
        tot_p, blen = st.regs[1], st.regs[4]
        check_mem_access(st, tot_p, 8, True, obligations, f"sdtc_tot_0x{st.pc:x}")
        tag = f"sdtc_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        tot = z3.BitVec(f"{tag}_tot", 64)
        st.mem = store_le(st.mem, tot_p, tot, 8)
        ok = z3.And(z3.ULE(ret, blen), z3.ULE(tot, bv64(_MAX_ELEMS)))
        err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_single_batch(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_SBATCH_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_single_batch(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_SBATCH_SIZE), st.regs[1], st.regs[2]),
    )


def _post_single_batch(e: SymState, r: SymState) -> z3.BoolRef:
    blen, ret = e.regs[2], r.regs[0]
    err = z3.Or(ret == bv64(-4), ret == bv64(-5), ret == bv64(-6), ret == bv64(-1))
    return z3.If(
        blen == bv64(0),
        ret == bv64(-4),
        z3.If(
            load_le(e.mem, e.regs[1], 1) != z3.BitVecVal(0, 8),
            ret == bv64(-1),
            z3.Or(ret == blen, err),
        ),
    )


def _setup_span_pfx_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_SPFX_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_span_pfx_dec(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_SPFX_SIZE), st.regs[1], st.regs[2]),
    )


def _post_span_pfx_dec(e: SymState, r: SymState) -> z3.BoolRef:
    blen, ret = e.regs[2], r.regs[0]
    ok = z3.And(z3.UGE(ret, bv64(42)), z3.ULE(ret, bv64(60)), z3.ULE(ret, blen))
    err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
    return z3.Or(ok, err)


def _setup_span_pfx_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("pfx", st.regs[2], bv64(_SPFX_SIZE), writable=False),
    ])


def _pre_span_pfx_enc(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_SPFX_SIZE)),
    )


def _post_span_pfx_enc(e: SymState, r: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], r.regs[0]
    ok = z3.And(z3.UGE(ret, bv64(42)), z3.ULE(ret, bv64(60)), z3.ULE(ret, cap))
    return z3.Or(ok, ret == bv64(-4))


def _setup_read_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_STX_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_read_tx(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_STX_SIZE), st.regs[1], st.regs[2]),
    )


def _is_err_val(ret: z3.BitVecRef, codes: Tuple[int, ...]) -> bool:
    s = z3.simplify(ret)
    return z3.is_bv_value(s) and s.as_long() in tuple(c & 0xFFFFFFFFFFFFFFFF for c in codes)


def _post_read_tx(e: SymState, r: SymState) -> z3.BoolRef:
    out, blen, ret = e.regs[0], e.regs[2], r.regs[0]
    err = z3.Or(ret == bv64(-4), ret == bv64(-6), ret == bv64(-1))
    if _is_err_val(ret, (-4, -6, -1)):
        return z3.If(blen == bv64(0), ret == bv64(-4), err)
    ty = load_le(r.mem, out + bv64(16), 8)
    valid_ty = z3.Or(ty == bv64(0), ty == bv64(1), ty == bv64(2), ty == bv64(4))
    ok = z3.And(
        z3.UGE(ret, bv64(1)),
        z3.ULE(ret, blen),
        z3.ULE(ret, bv64(_MAX_ELEMS + 1)),
        load_le(r.mem, out + bv64(0), 8) == e.regs[1],
        load_le(r.mem, out + bv64(8), 8) == ret,
        valid_ty,
    )
    return z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok, err))


def _saved_regs(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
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


def _setup_derive_origins(st: SymState) -> None:
    st.regions.extend([
        MemRegion("origins", st.regs[0], st.regs[1] << bv64(3), writable=True),
        MemRegion("bits", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_derive_origins(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(_MAX_ELEMS)),
        _disjoint_dyn(st.regs[0], st.regs[1] << bv64(3), st.regs[3], st.regs[4]),
    )


def _sdo_inv(e: SymState, st: SymState) -> z3.BoolRef:
    out0, cnt, last_org, bits, blen = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    exp_blen = z3.LShR(cnt, bv64(3)) + z3.If((cnt & bv64(7)) != bv64(0), bv64(1), bv64(0))
    return z3.And(
        st.regs[0] == out0,
        st.regs[1] == cnt,
        st.regs[3] == bits,
        st.regs[4] == blen,
        blen == exp_blen,
        z3.UGE(cnt, bv64(1)),
        z3.ULE(cnt, bv64(_MAX_ELEMS)),
        z3.ULT(st.regs[5], cnt),
        z3.ULE(st.regs[2], last_org),
    )


def _setup_decode_tx_counts(st: SymState) -> None:
    st.regions.extend([
        MemRegion("counts", st.regs[0], st.regs[2] << bv64(3), writable=True),
        MemRegion("total", st.regs[1], bv64(8), writable=True),
        MemRegion("buf", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_decode_tx_counts(st: SymState) -> z3.BoolRef:
    csz = st.regs[2] << bv64(3)
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_ELEMS)),
        z3.ULE(st.regs[4], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], csz, st.regs[1], bv64(8)),
        _disjoint_dyn(st.regs[0], csz, st.regs[3], st.regs[4]),
        _disjoint_dyn(st.regs[1], bv64(8), st.regs[3], st.regs[4]),
    )


def _sdtc_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cnts, tot_p, bcnt, buf, blen = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    i, off, tot = st.regs[24], st.regs[25], st.regs[26]
    return z3.And(
        _saved_regs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == cnts,
        st.regs[20] == tot_p,
        st.regs[21] == bcnt,
        st.regs[22] == buf,
        st.regs[23] == blen,
        z3.ULE(i, bcnt),
        z3.ULE(off, blen),
        z3.ULE(tot, bv64(_MAX_ELEMS)),
    )


def _post_decode_tx_counts(e: SymState, r: SymState) -> z3.BoolRef:
    blen, ret = e.regs[4], r.regs[0]
    err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1))
    if _is_err_val(ret, (-4, -2, -1)):
        return err
    ok = z3.And(z3.ULE(ret, blen), z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(_MAX_ELEMS)))
    return z3.Or(ok, err)


def _setup_parse_meta(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_SPAN_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_parse_meta(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_SPAN_SIZE), st.regs[1], st.regs[2]),
    )


def _post_parse_meta(e: SymState, r: SymState) -> z3.BoolRef:
    out, blen, max_b, ret = e.regs[0], e.regs[2], e.regs[3], r.regs[0]
    err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1), ret == bv64(-14))
    if _is_err_val(ret, (-4, -2, -1, -14)):
        return z3.If(blen == bv64(0), ret == bv64(-4), err)
    bcnt = load_le(r.mem, out + bv64(56), 8)
    ok = z3.And(
        z3.UGE(ret, bv64(44)),
        z3.ULE(ret, blen),
        z3.UGE(bcnt, bv64(1)),
        z3.ULE(bcnt, max_b),
        z3.ULE(bcnt, bv64(_MAX_ELEMS)),
    )
    return z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok, err))



def _setup_parse_hdr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_SPAN_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
        MemRegion("tx_counts", st.regs[3], st.regs[4] << bv64(3), writable=True),
    ])


def _pre_parse_hdr(st: SymState) -> z3.BoolRef:
    tcsz = st.regs[4] << bv64(3)
    return z3.And(
        z3.ULE(st.regs[2], bv64(_MAX_BUF)),
        z3.ULE(st.regs[4], bv64(_MAX_ELEMS)),
        _disjoint_dyn(st.regs[0], bv64(_SPAN_SIZE), st.regs[1], st.regs[2]),
        _disjoint_dyn(st.regs[0], bv64(_SPAN_SIZE), st.regs[3], tcsz),
        _disjoint_dyn(st.regs[3], tcsz, st.regs[1], st.regs[2]),
    )


def _post_parse_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf, blen, max_b, ret = e.regs[0], e.regs[1], e.regs[2], e.regs[4], r.regs[0]
    err = z3.Or(ret == bv64(-4), ret == bv64(-2), ret == bv64(-1), ret == bv64(-14))
    if _is_err_val(ret, (-4, -2, -1, -14)):
        return z3.If(blen == bv64(0), ret == bv64(-4), err)
    bcnt = load_le(r.mem, out + bv64(56), 8)
    ok = z3.And(
        z3.UGE(ret, bv64(44)),
        z3.ULE(ret, blen),
        z3.UGE(bcnt, bv64(1)),
        z3.ULE(bcnt, max_b),
        z3.ULE(bcnt, bv64(_MAX_ELEMS)),
        load_le(r.mem, out + bv64(88), 8) == buf + ret,
        load_le(r.mem, out + bv64(96), 8) == blen - ret,
        load_le(r.mem, out + bv64(104), 8) == ret,
    )
    return z3.If(blen == bv64(0), ret == bv64(-4), z3.Or(ok, err))


register_spec(ProofSpec(
    name="mako_batch_copy32",
    setup=_setup_copy(32),
    postcond=_post_copy32,
))
register_spec(ProofSpec(
    name="mako_batch_copy40",
    setup=_setup_copy(40),
    postcond=_post_copy40,
))
register_spec(ProofSpec(
    name="mako_batch_store_u64",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(8), writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0], 8) == e.regs[1],
    ),
))
register_spec(ProofSpec(
    name="mako_batch_read_be_u64",
    setup=_setup_read_be,
    precond=_pre_read_be,
    postcond=_post_read_be,
))
register_spec(ProofSpec(
    name="mako_batch_rlp_hdr",
    setup=_setup_rlp_hdr,
    precond=_pre_rlp_hdr,
    postcond=_post_rlp_hdr,
))
register_spec(ProofSpec(
    name="mako_batch_rlp_u64",
    setup=_setup_rlp_u64,
    precond=_pre_rlp_u64,
    postcond=_post_rlp_u64,
))
register_spec(ProofSpec(
    name="mako_single_batch_decode",
    setup=_setup_single_batch,
    precond=_pre_single_batch,
    call_handler=_batch_call_handler,
    postcond=_post_single_batch,
))
register_spec(ProofSpec(
    name="mako_span_prefix_decode",
    setup=_setup_span_pfx_dec,
    precond=_pre_span_pfx_dec,
    call_handler=_batch_call_handler,
    postcond=_post_span_pfx_dec,
))
register_spec(ProofSpec(
    name="mako_span_prefix_encode",
    setup=_setup_span_pfx_enc,
    precond=_pre_span_pfx_enc,
    call_handler=_batch_call_handler,
    postcond=_post_span_pfx_enc,
))
register_spec(ProofSpec(
    name="mako_span_read_tx_data",
    setup=_setup_read_tx,
    precond=_pre_read_tx,
    call_handler=_batch_call_handler,
    postcond=_post_read_tx,
))
register_spec(ProofSpec(
    name="mako_span_derive_origins",
    setup=_setup_derive_origins,
    precond=_pre_derive_origins,
    loops=(
        LoopInvariant(
            label=".Lsdo_loop",
            invariant=_sdo_inv,
            variant=lambda e, st: st.regs[5],
            havoc_regs=(2, 5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-3),
        r.regs[0] == bv64(-1),
    ),
))
register_spec(ProofSpec(
    name="mako_span_decode_tx_counts",
    setup=_setup_decode_tx_counts,
    precond=_pre_decode_tx_counts,
    call_handler=_batch_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsdtc_loop",
            invariant=_sdtc_inv,
            variant=lambda e, st: e.regs[2] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_decode_tx_counts,
))
register_spec(ProofSpec(
    name="mako_span_parse_meta",
    setup=_setup_parse_meta,
    precond=_pre_parse_meta,
    call_handler=_batch_call_handler,
    postcond=_post_parse_meta,
))

register_spec(ProofSpec(
    name="mako_span_batch_parse_header",
    setup=_setup_parse_hdr,
    precond=_pre_parse_hdr,
    call_handler=_batch_call_handler,
    postcond=_post_parse_hdr,
))
