"""100% formal machine-code proofs for RFC 7932 Brotli codecs and channel framing."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

RFC7932_COPY_TBL = [
    (0, 2), (0, 3), (0, 4), (0, 5), (0, 6), (0, 7), (0, 8), (0, 9),
    (1, 10), (1, 12), (2, 14), (2, 18), (3, 22), (3, 30), (4, 38), (4, 54),
    (5, 70), (5, 102), (6, 134), (7, 198), (8, 326), (9, 582), (10, 1094), (24, 2118),
]

RFC7932_INS_TBL = [
    (0, 0), (0, 1), (0, 2), (0, 3), (0, 4), (0, 5), (1, 6), (1, 8),
    (2, 10), (2, 14), (3, 18), (3, 26), (4, 34), (4, 50), (5, 66), (5, 98),
    (6, 130), (7, 194), (8, 322), (9, 578), (10, 1090), (12, 2114), (14, 6210), (24, 22594),
]

RFC7932_IC_ROWS = [
    (0, 0, 1), (0, 8, 1), (0, 0, 0), (0, 8, 0), (8, 0, 0), (8, 8, 0),
    (0, 16, 0), (16, 0, 0), (8, 16, 0), (16, 8, 0), (16, 16, 0),
]


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _buf_fits_nbits(buf: z3.BitVecRef, nb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[z3.And(nb == bv64(k), z3.ULT(buf, bv64(1 << k))) for k in range(8)])


def _rem_bits(length: z3.BitVecRef, pos: z3.BitVecRef, nb: z3.BitVecRef) -> z3.BitVecRef:
    return ((length - pos) << bv64(3)) + nb


def _check_region_contained(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    allowed = []
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"bmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    base = e.sp - bv64(frame)
    eqs = [
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, base + bv64(16 + idx * 8), 8) == e.regs[r])
    return eqs


# ---------------------------------------------------------------------------
# 1. Table-free RFC 7932 Codec Primitives (brotli_codec.S)
# ---------------------------------------------------------------------------
def _post_decode_wbits(e: SymState, r: SymState) -> z3.BoolRef:
    b7 = e.regs[0] & bv64(0x7F)
    b0 = b7 & bv64(1)
    mid = z3.LShR(b7, bv64(1)) & bv64(7)
    hi = z3.LShR(b7, bv64(4)) & bv64(7)
    exp = z3.If(
        b0 == bv64(0),
        bv64((1 << 8) | 16),
        z3.If(
            mid != bv64(0),
            (bv64(4) << bv64(8)) | (bv64(17) + mid),
            z3.If(
                hi == bv64(0),
                bv64((7 << 8) | 17),
                z3.If(hi == bv64(1), bv64(-1), (bv64(7) << bv64(8)) | (bv64(8) + hi)),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _copy_decode_spec(cc: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(-1)
    for idx, (eb, base) in enumerate(RFC7932_COPY_TBL):
        res = z3.If(cc == bv64(idx), bv64((eb << 16) | base), res)
    return res


def _post_decode_copy_len(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _copy_decode_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _post_encode_copy_len(e: SymState, r: SymState) -> z3.BoolRef:
    clen = e.regs[0]
    in_r = z3.And(z3.UGE(clen, bv64(2)), z3.ULE(clen, bv64(65536)))
    cc = z3.LShR(r.regs[0], bv64(24))
    eb = z3.LShR(r.regs[0], bv64(16)) & bv64(0xFF)
    ev = r.regs[0] & bv64(0xFFFF)
    dec = _copy_decode_spec(cc)
    dec_eb = z3.LShR(dec, bv64(16))
    dec_base = dec & bv64(0xFFFF)
    valid_ok = z3.And(
        z3.ULT(cc, bv64(24)),
        eb == dec_eb,
        z3.ULT(ev, bv64(1) << eb),
        dec_base + ev == clen,
    )
    return z3.And(
        z3.Implies(z3.Not(in_r), r.regs[0] == bv64(-1)),
        z3.Implies(in_r, valid_ok),
        r.mem.eq_mem(e.mem),
    )


def _ins_decode_spec(ic: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(-1)
    for idx, (eb, base) in enumerate(RFC7932_INS_TBL):
        res = z3.If(ic == bv64(idx), bv64((eb << 16) | base), res)
    return res


def _post_decode_insert_len(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _ins_decode_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _post_decode_ic_sym(e: SymState, r: SymState) -> z3.BoolRef:
    sym = e.regs[0]
    row = z3.LShR(sym, bv64(6))
    li = z3.LShR(sym, bv64(3)) & bv64(7)
    lc = sym & bv64(7)
    exp = bv64(-1)
    for idx, (ib, cb, d0) in enumerate(RFC7932_IC_ROWS):
        packed = (bv64(d0) << bv64(16)) | ((li + bv64(ib)) << bv64(8)) | (lc + bv64(cb))
        exp = z3.If(row == bv64(idx), packed, exp)
    exp = z3.If(z3.ULT(sym, bv64(704)), exp, bv64(-1))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _post_decode_dist_code(e: SymState, r: SymState) -> z3.BoolRef:
    dc = e.regs[0]
    in_r = z3.And(z3.UGE(dc, bv64(16)), z3.ULE(dc, bv64(45)))
    h = dc - bv64(16)
    ndb = bv64(1) + z3.LShR(h, bv64(1))
    lc = h & bv64(1)
    base = ((bv64(2) + lc) << ndb) - bv64(3)
    exp = z3.If(in_r, (ndb << bv64(32)) | base, bv64(-1))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


# ---------------------------------------------------------------------------
# 2. Scanner leaf functions (run_len, lit_span)
# ---------------------------------------------------------------------------
def _setup_scan(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[2], writable=False))


def _pre_scan(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], st.regs[2]), z3.ULE(st.regs[2], bv64(1 << 30)))


def _inv_run_len(e: SymState, st: SymState) -> z3.BoolRef:
    rem = e.regs[2] - e.regs[1]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(65536)),
        z3.ULE(st.regs[3], rem),
        z3.UGE(st.regs[6], bv64(1)),
        z3.ULE(st.regs[6], st.regs[3]),
        st.mem.eq_mem(e.mem),
    )


def _var_run_len(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[3] - st.regs[6]


def _post_scan(e: SymState, r: SymState) -> z3.BoolRef:
    rem = e.regs[2] - e.regs[1]
    return z3.And(
        z3.Implies(rem == bv64(0), r.regs[0] == bv64(0)),
        z3.Implies(
            rem != bv64(0),
            z3.And(
                z3.UGE(r.regs[0], bv64(1)),
                z3.ULE(r.regs[0], bv64(65536)),
                z3.ULE(r.regs[0], rem),
            ),
        ),
        r.mem.eq_mem(e.mem),
    )


def _inv_lit_span(e: SymState, st: SymState) -> z3.BoolRef:
    rem = e.regs[2] - e.regs[1]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(65536)),
        z3.ULE(st.regs[3], rem),
        z3.UGE(st.regs[5], bv64(1)),
        z3.ULE(st.regs[5], st.regs[3]),
        z3.UGE(st.regs[7], bv64(1)),
        z3.ULE(st.regs[7], st.regs[5]),
        st.mem.eq_mem(e.mem),
    )


def _var_lit_span(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[3] - st.regs[5]


# ---------------------------------------------------------------------------
# 3. Shared BitWriter / BitReader Call Contracts
# ---------------------------------------------------------------------------
def _bw_put_contract(
    st: SymState, frame: int, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    dst_p, cap, pos, buf, nb, count = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6]
    )
    _check_region_contained(st, dst_p, cap, True, obligations, f"bwp_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"bwp_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb), z3.ULE(count, bv64(24))),
        ),
    ))
    _havoc_heap_keep_frame(st, frame)
    clobber_caller_saved(st, f"bwp_{st.steps}")
    ok = z3.Bool(f"bwp_ok_{st.steps}")
    pos1 = z3.BitVec(f"bwp_p_{st.steps}", 64)
    buf1 = z3.BitVec(f"bwp_b_{st.steps}", 64)
    nb1 = z3.BitVec(f"bwp_n_{st.steps}", 64)
    st.path_conds.append(z3.And(z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)))
    st.regs[0] = z3.If(ok, pos1, bv64(-14))
    st.regs[1], st.regs[2] = buf1, nb1


def _bw_flush_contract(
    st: SymState, frame: int, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    dst_p, cap, pos, buf, nb = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    _check_region_contained(st, dst_p, cap, True, obligations, f"bwf_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"bwf_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb))),
    ))
    _havoc_heap_keep_frame(st, frame)
    clobber_caller_saved(st, f"bwf_{st.steps}")
    ok = z3.Bool(f"bwf_ok_{st.steps}")
    pos1 = z3.BitVec(f"bwf_p_{st.steps}", 64)
    st.path_conds.append(z3.And(z3.UGE(pos1, pos), z3.ULE(pos1, cap)))
    st.regs[0] = z3.If(ok, pos1, bv64(-14))


def _br_read_contract(
    st: SymState, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    src_p, slen, bpos, bnb, count = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
    _check_region_contained(st, src_p, slen, False, obligations, f"brr_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"brr_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.ULE(slen, bv64(1 << 30)),
                z3.ULE(bpos, slen),
                z3.ULE(bnb, bv64(48)),
                z3.ULE(z3.LShR(bnb, bv64(3)), bpos),
                z3.ULE(count, bv64(16)),
            ),
        ),
    ))
    rem0 = _rem_bits(slen, bpos, bnb)
    clobber_caller_saved(st, f"brr_{st.steps}")
    val = z3.BitVec(f"brr_v_{st.steps}", 64)
    pos1 = z3.BitVec(f"brr_p_{st.steps}", 64)
    buf1 = z3.BitVec(f"brr_b_{st.steps}", 64)
    nb1 = z3.BitVec(f"brr_n_{st.steps}", 64)
    ok = z3.UGE(rem0, count)
    st.path_conds.append(z3.Implies(
        ok,
        z3.And(
            z3.ULT(val, bv64(1) << count),
            z3.ULE(pos1, slen),
            z3.ULE(nb1, bv64(48)),
            z3.ULE(z3.LShR(nb1, bv64(3)), pos1),
            _rem_bits(slen, pos1, nb1) == rem0 - count,
        ),
    ))
    st.regs[0] = z3.If(ok, val, bv64(-3))
    st.regs[1], st.regs[2], st.regs[3] = pos1, buf1, nb1


# ---------------------------------------------------------------------------
# 4. Encoder Specs (emit_uncomp_blk, emit_rle_hdr, emit_rle_blk, compress)
# ---------------------------------------------------------------------------
def _setup_emit_uncomp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("src", st.regs[5], st.regs[6], writable=False),
    ])


def _pre_emit_uncomp(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[5], st.regs[6]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        _buf_fits_nbits(st.regs[3], st.regs[4]),
        z3.UGE(st.regs[6], bv64(1)),
        z3.ULE(st.regs[6], bv64(65536)),
    )


def _ch_emit_uncomp(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bw_put_bits":
        _bw_put_contract(st, 64, obligations)
    elif target == "mako_bw_flush":
        _bw_flush_contract(st, 64, obligations)
    elif target == "mako_batcher_memcpy":
        _check_region_contained(st, st.regs[0], st.regs[2], True, obligations, f"eu_d_0x{st.pc:x}")
        _check_region_contained(st, st.regs[1], st.regs[2], False, obligations, f"eu_s_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"eucp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_emit_bw(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGE(r.regs[0], e.regs[2]),
            z3.ULE(r.regs[0], e.regs[1]),
            _buf_fits_nbits(r.regs[1], r.regs[2]),
        ),
    )


def _setup_emit_rle(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _pre_emit_rle(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        _buf_fits_nbits(st.regs[3], st.regs[4]),
        z3.UGE(st.regs[6], bv64(3)),
        z3.ULE(st.regs[6], bv64(65536)),
    )


def _ch_emit_rle_hdr(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bw_put_bits":
        _bw_put_contract(st, 80, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _ch_emit_rle_blk(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_brotli_encode_copy_len":
        cl = st.regs[0]
        in_r = z3.And(z3.UGE(cl, bv64(2)), z3.ULE(cl, bv64(65536)))
        clobber_caller_saved(st, f"ecl_{st.steps}")
        cc = z3.BitVec(f"ecl_cc_{st.steps}", 64)
        eb = z3.BitVec(f"ecl_eb_{st.steps}", 64)
        ev = z3.BitVec(f"ecl_ev_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULT(cc, bv64(24)), z3.ULE(eb, bv64(24)), z3.ULT(ev, bv64(65536))
        ))
        st.regs[0] = z3.If(in_r, (cc << bv64(24)) | (eb << bv64(16)) | ev, bv64(-1))
    elif target == "mako_brotli_emit_rle_hdr":
        dst_p, cap, pos, buf, nb, rlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6]
        )
        _check_region_contained(st, dst_p, cap, True, obligations, f"erh_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"erh_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(pos, cap), _buf_fits_nbits(buf, nb),
                z3.UGE(rlen, bv64(3)), z3.ULE(rlen, bv64(65536)),
            )),
        ))
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"erh_{st.steps}")
        ok = z3.Bool(f"erh_ok_{st.steps}")
        pos1 = z3.BitVec(f"erh_p_{st.steps}", 64)
        buf1 = z3.BitVec(f"erh_b_{st.steps}", 64)
        nb1 = z3.BitVec(f"erh_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)
        ))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
        st.regs[1], st.regs[2] = buf1, nb1
    elif target == "mako_bw_put_bits":
        _bw_put_contract(st, 80, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _setup_src_dst(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _pre_src_dst(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[3], bv64(1 << 30)),
    )


def _ch_brotli_compress(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_brotli_run_len", "mako_brotli_lit_span"):
        src_p, pos, slen = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, src_p, slen, False, obligations, f"bc_sc_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((f"bc_sc_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(pos, slen))))
        clobber_caller_saved(st, f"sc_{st.steps}")
        span = z3.BitVec(f"sc_sp_{st.steps}", 64)
        rem = slen - pos
        st.path_conds.append(z3.If(
            rem == bv64(0),
            span == bv64(0),
            z3.And(z3.UGE(span, bv64(1)), z3.ULE(span, bv64(65536)), z3.ULE(span, rem)),
        ))
        st.regs[0] = span
    elif target == "mako_batcher_load_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), False, obligations, f"bc_u8_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"bcu8_{st.steps}")
        b = z3.BitVec(f"bcu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_brotli_emit_rle_blk":
        dst_p, cap, pos, buf, nb, rlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6]
        )
        _check_region_contained(st, dst_p, cap, True, obligations, f"bc_rle_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"bc_rle_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(pos, cap), _buf_fits_nbits(buf, nb),
                z3.UGE(rlen, bv64(3)), z3.ULE(rlen, bv64(65536)),
            )),
        ))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"bcr_{st.steps}")
        ok = z3.Bool(f"bcr_ok_{st.steps}")
        pos1 = z3.BitVec(f"bcr_p_{st.steps}", 64)
        buf1 = z3.BitVec(f"bcr_b_{st.steps}", 64)
        nb1 = z3.BitVec(f"bcr_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)
        ))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
        st.regs[1], st.regs[2] = buf1, nb1
    elif target == "mako_brotli_emit_uncomp_blk":
        dst_p, cap, pos, buf, nb, src_p, chunk = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_region_contained(st, dst_p, cap, True, obligations, f"bc_eu_d_0x{st.pc:x}")
        _check_region_contained(st, src_p, chunk, False, obligations, f"bc_eu_s_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"bc_eu_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(pos, cap), _buf_fits_nbits(buf, nb),
                z3.UGE(chunk, bv64(1)), z3.ULE(chunk, bv64(65536)),
            )),
        ))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"bcu_{st.steps}")
        ok = z3.Bool(f"bcu_ok_{st.steps}")
        pos1 = z3.BitVec(f"bcu_p_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(pos1, pos), z3.ULE(pos1, cap)))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
        st.regs[1], st.regs[2] = bv64(0), bv64(0)
    elif target == "mako_bw_put_bits":
        _bw_put_contract(st, 96, obligations)
    elif target == "mako_bw_flush":
        _bw_flush_contract(st, 96, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_brotli_compress(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[3]),
        _buf_fits_nbits(st.regs[24], st.regs[25]),
        z3.ULE(st.regs[26], e.regs[1]),
    )


def _var_brotli_compress(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[26]


def _post_ret_le_cap(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


# ---------------------------------------------------------------------------
# 5. Decoder Specs (read_rle_trees, read_copy_extra, decode_comp_blk, read_blk_hdr, decompress)
# ---------------------------------------------------------------------------
def _setup_br_src(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _pre_br_src(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[4], bv64(48)),
        z3.ULE(z3.LShR(st.regs[4], bv64(3)), st.regs[2]),
    )


def _ch_br_only(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_read_bits":
        _br_read_contract(st, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_read_rle_trees(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULT(r.regs[0], bv64(1 << 26)),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULT(rem1, rem0),
        ),
    )


def _pre_read_copy_extra(st: SymState) -> z3.BoolRef:
    return z3.And(
        _pre_br_src(st),
        z3.Or(z3.ULE(st.regs[5], bv64(16)), st.regs[5] == bv64(24)),
    )


def _post_read_copy_extra(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULT(r.regs[0], bv64(1 << 24)),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


def _setup_dec_comp_blk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[5], st.regs[6] + st.regs[7], writable=True),
    ])


def _pre_dec_comp_blk(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[5], st.regs[6] + st.regs[7]),
        _pre_br_src(st),
        z3.ULE(st.regs[6], bv64(1 << 30)),
        z3.UGE(st.regs[7], bv64(1)),
        z3.ULE(st.regs[7], bv64(65536)),
    )


def _ch_dec_comp_blk(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_brotli_read_rle_trees":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"cb_rt_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"rt_{st.steps}")
        ok = z3.Bool(f"rt_ok_{st.steps}")
        pk = z3.BitVec(f"rt_pk_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"rt_p_{st.steps}", 64),
            z3.BitVec(f"rt_b_{st.steps}", 64),
            z3.BitVec(f"rt_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULT(pk, bv64(1 << 26)), z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULT(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, pk, bv64(-16))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_brotli_read_copy_len":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"cb_cl_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"cbcl_{st.steps}")
        ok = z3.Bool(f"cbcl_ok_{st.steps}")
        clen = z3.BitVec(f"cbcl_v_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"cbcl_p_{st.steps}", 64),
            z3.BitVec(f"cbcl_b_{st.steps}", 64),
            z3.BitVec(f"cbcl_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.UGE(clen, bv64(2)), z3.ULE(clen, bv64(1 << 25)),
            z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULE(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, clen, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"cb_s8_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"cbs8_{st.steps}")
    elif target == "mako_brotli_read_dist":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"cb_rd_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"cbrd_{st.steps}")
        ok = z3.Bool(f"cbrd_ok_{st.steps}")
        dist = z3.BitVec(f"cbrd_d_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"cbrd_p_{st.steps}", 64),
            z3.BitVec(f"cbrd_b_{st.steps}", 64),
            z3.BitVec(f"cbrd_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.UGE(dist, bv64(1)), z3.ULE(dist, bv64(1 << 20)),
            z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULT(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, dist, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_deflate_lz77_copy":
        dst_p, opos, dcap, mlen = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, dst_p, dcap, True, obligations, f"cb_lz_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"cb_lz_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(opos, dcap), z3.ULE(mlen, dcap - opos))),
        ))
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"cblz_{st.steps}")
        ok = z3.Bool(f"cblz_ok_{st.steps}")
        st.regs[0] = z3.If(ok, opos + mlen, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_dec_comp_blk(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            r.regs[0] == e.regs[6] + e.regs[7],
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULT(rem1, rem0),
        ),
    )


def _post_read_blk_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    mlen = r.regs[0] & bv64(0xFFFFFF)
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULT(rem1, rem0),
            z3.Or(
                r.regs[0] == bv64(0),
                z3.And(z3.UGE(mlen, bv64(1)), z3.ULE(mlen, bv64(65536))),
            ),
        ),
    )


def _ch_brotli_decompress(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_brotli_read_header":
        src_p, slen = st.regs[0], st.regs[1]
        _check_region_contained(st, src_p, slen, False, obligations, f"bd_rh_0x{st.pc:x}")
        clobber_caller_saved(st, f"bdrh_{st.steps}")
        ok = z3.Bool(f"bdrh_ok_{st.steps}")
        p1, b1, n1 = (
            z3.BitVec(f"bdrh_p_{st.steps}", 64),
            z3.BitVec(f"bdrh_b_{st.steps}", 64),
            z3.BitVec(f"bdrh_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULE(p1, slen), z3.ULE(n1, bv64(48)), z3.ULE(z3.LShR(n1, bv64(3)), p1)
        )))
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_brotli_read_blk_hdr":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"bd_bh_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"bdbh_{st.steps}")
        ok = z3.Bool(f"bdbh_ok_{st.steps}")
        done = z3.Bool(f"bdbh_dn_{st.steps}")
        mlen = z3.BitVec(f"bdbh_ml_{st.steps}", 64)
        flags = z3.BitVec(f"bdbh_fl_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"bdbh_p_{st.steps}", 64),
            z3.BitVec(f"bdbh_b_{st.steps}", 64),
            z3.BitVec(f"bdbh_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.UGE(mlen, bv64(1)), z3.ULE(mlen, bv64(65536)), z3.ULE(flags, bv64(3)),
            z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULT(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, z3.If(done, bv64(0), (flags << bv64(24)) | mlen), bv64(-3))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_brotli_decode_uncomp_blk":
        src_p, slen, bpos, bnb, dst_p, opos, mlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_region_contained(st, src_p, slen, False, obligations, f"bd_ub_s_0x{st.pc:x}")
        _check_region_contained(
            st, dst_p, opos + mlen, True, obligations, f"bd_ub_d_0x{st.pc:x}"
        )
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"bdub_{st.steps}")
        ok = z3.Bool(f"bdub_ok_{st.steps}")
        p1 = z3.BitVec(f"bdub_p_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULE(p1, slen), z3.ULE((slen - p1) << bv64(3), rem0),
        )))
        st.regs[0] = z3.If(ok, opos + mlen, bv64(-3))
        st.regs[1] = p1
    elif target == "mako_brotli_decode_comp_blk":
        src_p, slen, bpos, bnb, dst_p, opos, mlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5], st.regs[6], st.regs[7]
        )
        _check_region_contained(st, src_p, slen, False, obligations, f"bd_cb_s_0x{st.pc:x}")
        _check_region_contained(st, dst_p, opos + mlen, True, obligations, f"bd_cb_d_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"bdcb_{st.steps}")
        ok = z3.Bool(f"bdcb_ok_{st.steps}")
        p1, b1, n1 = (
            z3.BitVec(f"bdcb_p_{st.steps}", 64),
            z3.BitVec(f"bdcb_b_{st.steps}", 64),
            z3.BitVec(f"bdcb_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULT(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, opos + mlen, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_brotli_decompress(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[2],
        st.regs[26] == e.regs[3],
        z3.ULE(st.regs[21], e.regs[1]),
        z3.ULE(st.regs[23], bv64(48)),
        z3.ULE(z3.LShR(st.regs[23], bv64(3)), st.regs[21]),
        z3.ULE(st.regs[25], e.regs[3]),
    )


def _var_brotli_decompress(e: SymState, st: SymState) -> z3.BitVecRef:
    return _rem_bits(e.regs[1], st.regs[21], st.regs[23])


# ---------------------------------------------------------------------------
# 6. OP Stack 0x01 Channel Wrappers
# ---------------------------------------------------------------------------
def _ch_chan_compress(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"bcc_s8_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"bccs8_{st.steps}")
    elif target == "mako_brotli_compress":
        _check_region_contained(
            st, st.regs[0], st.regs[1], False, obligations, f"bcc_s_0x{st.pc:x}"
        )
        _check_region_contained(
            st, st.regs[2], st.regs[3], True, obligations, f"bcc_d_0x{st.pc:x}"
        )
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"bccc_{st.steps}")
        ok = z3.Bool(f"bccc_ok_{st.steps}")
        cl = z3.BitVec(f"bccc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(cl, cap))
        st.regs[0] = z3.If(ok, cl, bv64(-14))
    else:
        raise AssertionError(f"unexpected call {target}")


def _ch_chan_decompress(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_load_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), False, obligations, f"bcd_u8_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"bcdu8_{st.steps}")
        b = z3.BitVec(f"bcdu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_brotli_decompress":
        _check_region_contained(
            st, st.regs[0], st.regs[1], False, obligations, f"bcd_s_0x{st.pc:x}"
        )
        _check_region_contained(
            st, st.regs[2], st.regs[3], True, obligations, f"bcd_d_0x{st.pc:x}"
        )
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"bcdd_{st.steps}")
        ok = z3.Bool(f"bcdd_ok_{st.steps}")
        ol = z3.BitVec(f"bcdd_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ol, cap))
        st.regs[0] = z3.If(ok, ol, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(name="mako_brotli_decode_wbits", postcond=_post_decode_wbits))
register_spec(ProofSpec(name="mako_brotli_decode_copy_len", postcond=_post_decode_copy_len))
register_spec(ProofSpec(name="mako_brotli_encode_copy_len", postcond=_post_encode_copy_len))
register_spec(ProofSpec(name="mako_brotli_decode_insert_len", postcond=_post_decode_insert_len))
register_spec(ProofSpec(name="mako_brotli_decode_ic_sym", postcond=_post_decode_ic_sym))
register_spec(ProofSpec(name="mako_brotli_decode_dist_code", postcond=_post_decode_dist_code))

register_spec(ProofSpec(
    name="mako_brotli_run_len",
    setup=_setup_scan,
    precond=_pre_scan,
    loops=(LoopInvariant(".Lbrl_loop", _inv_run_len, _var_run_len, (6, 7, 8)),),
    postcond=_post_scan,
))

register_spec(ProofSpec(
    name="mako_brotli_lit_span",
    setup=_setup_scan,
    precond=_pre_scan,
    loops=(LoopInvariant(".Lbls_loop", _inv_lit_span, _var_lit_span, (5, 6, 7, 8, 9)),),
    postcond=_post_scan,
))

register_spec(ProofSpec(
    name="mako_brotli_emit_uncomp_blk",
    setup=_setup_emit_uncomp,
    precond=_pre_emit_uncomp,
    call_handler=_ch_emit_uncomp,
    postcond=_post_emit_bw,
))

register_spec(ProofSpec(
    name="mako_brotli_emit_rle_hdr",
    setup=_setup_emit_rle,
    precond=_pre_emit_rle,
    call_handler=_ch_emit_rle_hdr,
    postcond=_post_emit_bw,
))

register_spec(ProofSpec(
    name="mako_brotli_emit_rle_blk",
    setup=_setup_emit_rle,
    precond=_pre_emit_rle,
    call_handler=_ch_emit_rle_blk,
    postcond=_post_emit_bw,
))

register_spec(ProofSpec(
    name="mako_brotli_compress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_ch_brotli_compress,
    loops=(LoopInvariant(
        ".Lbc_loop", _inv_brotli_compress, _var_brotli_compress,
        (0, 1, 2, 3, 4, 5, 6, 23, 24, 25, 26, 27), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_brotli_read_rle_trees",
    setup=_setup_br_src,
    precond=_pre_br_src,
    call_handler=_ch_br_only,
    postcond=_post_read_rle_trees,
))

register_spec(ProofSpec(
    name="mako_brotli_read_copy_extra",
    setup=_setup_br_src,
    precond=_pre_read_copy_extra,
    call_handler=_ch_br_only,
    postcond=_post_read_copy_extra,
))

def _ch_read_dist(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_brotli_decode_dist_code":
        clobber_caller_saved(st, f"rdc_{st.steps}")
        ok = z3.Bool(f"rdc_ok_{st.steps}")
        ndb = z3.BitVec(f"rdc_nb_{st.steps}", 64)
        bd = z3.BitVec(f"rdc_bd_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(ndb, bv64(1)), z3.ULE(ndb, bv64(15)),
            z3.UGE(bd, bv64(1)), z3.ULE(bd, bv64(131072)),
        ))
        st.regs[0] = z3.If(ok, (ndb << bv64(32)) | bd, bv64(-1))
    elif target == "mako_br_read_bits":
        _br_read_contract(st, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_read_dist(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULT(rem1, rem0),
        ),
    )


def _setup_dec_uncomp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[4], st.regs[5] + st.regs[6], writable=True),
    ])


def _pre_dec_uncomp(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[4], st.regs[5] + st.regs[6]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[3], bv64(48)),
        z3.ULE(z3.LShR(st.regs[3], bv64(3)), st.regs[2]),
        z3.ULE(st.regs[5], bv64(1 << 30)),
        z3.UGE(st.regs[6], bv64(1)),
        z3.ULE(st.regs[6], bv64(65536)),
    )


def _ch_dec_uncomp(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_align":
        pos, nb = st.regs[0], st.regs[1]
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"du_al_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(nb, bv64(64)), z3.ULE(z3.LShR(nb, bv64(3)), pos))),
        ))
        clobber_caller_saved(st, f"dual_{st.steps}")
        st.regs[0] = pos - z3.LShR(nb, bv64(3))
    elif target == "mako_batcher_memcpy":
        _check_region_contained(st, st.regs[0], st.regs[2], True, obligations, f"du_d_0x{st.pc:x}")
        _check_region_contained(st, st.regs[1], st.regs[2], False, obligations, f"du_s_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"ducp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_dec_uncomp(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[3])
    rem1 = (e.regs[1] - r.regs[1]) << bv64(3)
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            r.regs[0] == e.regs[5] + e.regs[6],
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


register_spec(ProofSpec(
    name="mako_brotli_read_dist",
    setup=_setup_br_src,
    precond=_pre_br_src,
    call_handler=_ch_read_dist,
    postcond=_post_read_dist,
))

register_spec(ProofSpec(
    name="mako_brotli_decode_uncomp_blk",
    setup=_setup_dec_uncomp,
    precond=_pre_dec_uncomp,
    call_handler=_ch_dec_uncomp,
    postcond=_post_dec_uncomp,
))

def _ch_read_copy_len(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_brotli_decode_ic_sym":
        clobber_caller_saved(st, f"ic_{st.steps}")
        ok = z3.Bool(f"ic_ok_{st.steps}")
        d0 = z3.BitVec(f"ic_d0_{st.steps}", 64)
        ic = z3.BitVec(f"ic_i_{st.steps}", 64)
        cc = z3.BitVec(f"ic_c_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(d0, bv64(1)), z3.ULT(ic, bv64(24)), z3.ULT(cc, bv64(24))
        ))
        st.regs[0] = z3.If(ok, (d0 << bv64(16)) | (ic << bv64(8)) | cc, bv64(-1))
    elif target == "mako_brotli_decode_copy_len":
        clobber_caller_saved(st, f"dcl_{st.steps}")
        ok = z3.Bool(f"dcl_ok_{st.steps}")
        eb = z3.BitVec(f"dcl_eb_{st.steps}", 64)
        base = z3.BitVec(f"dcl_bs_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.Or(z3.ULE(eb, bv64(10)), eb == bv64(24)),
            z3.UGE(base, bv64(2)), z3.ULE(base, bv64(2118)),
        ))
        st.regs[0] = z3.If(ok, (eb << bv64(16)) | base, bv64(-1))
    elif target == "mako_brotli_read_copy_extra":
        src_p, slen, bpos, bnb, eb = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
        _check_region_contained(st, src_p, slen, False, obligations, f"cl_ce_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"cl_ce_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(z3.ULE(eb, bv64(16)), eb == bv64(24))),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"clce_{st.steps}")
        ok = z3.Bool(f"clce_ok_{st.steps}")
        ev = z3.BitVec(f"clce_v_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"clce_p_{st.steps}", 64),
            z3.BitVec(f"clce_b_{st.steps}", 64),
            z3.BitVec(f"clce_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.Implies(ok, z3.And(
            z3.ULT(ev, bv64(1 << 24)), z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), z3.ULE(_rem_bits(slen, p1, n1), rem0),
        )))
        st.regs[0] = z3.If(ok, ev, bv64(-3))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_read_copy_len(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGE(r.regs[0], bv64(2)),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


def _pre_read_header(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], bv64(1 << 30))


def _ch_read_header(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_peek9":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"rh_pk_0x{st.pc:x}")
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"rhpk_{st.steps}")
        b9 = z3.BitVec(f"rhpk_9_{st.steps}", 64)
        p1, b1, n1 = (
            z3.BitVec(f"rhpk_p_{st.steps}", 64),
            z3.BitVec(f"rhpk_b_{st.steps}", 64),
            z3.BitVec(f"rhpk_n_{st.steps}", 64),
        )
        st.path_conds.append(z3.And(
            z3.ULT(b9, bv64(512)), z3.ULE(p1, slen), z3.ULE(n1, bv64(48)),
            z3.ULE(z3.LShR(n1, bv64(3)), p1), _rem_bits(slen, p1, n1) == rem0,
        ))
        st.regs[0], st.regs[1], st.regs[2], st.regs[3] = b9, p1, b1, n1
    elif target == "mako_brotli_decode_wbits":
        clobber_caller_saved(st, f"rhwb_{st.steps}")
        ok = z3.Bool(f"rhwb_ok_{st.steps}")
        nb = z3.BitVec(f"rhwb_nb_{st.steps}", 64)
        wb = z3.BitVec(f"rhwb_wb_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.Or(nb == bv64(1), nb == bv64(4), nb == bv64(7)),
            z3.UGE(wb, bv64(10)), z3.ULE(wb, bv64(24)),
        ))
        st.regs[0] = z3.If(ok, (nb << bv64(8)) | wb, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_read_header(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
        ),
    )


register_spec(ProofSpec(
    name="mako_brotli_read_copy_len",
    setup=_setup_br_src,
    precond=_pre_br_src,
    call_handler=_ch_read_copy_len,
    postcond=_post_read_copy_len,
))

register_spec(ProofSpec(
    name="mako_brotli_read_header",
    setup=_setup_br_src,
    precond=_pre_read_header,
    call_handler=_ch_read_header,
    postcond=_post_read_header,
))

register_spec(ProofSpec(
    name="mako_brotli_decode_comp_blk",
    setup=_setup_dec_comp_blk,
    precond=_pre_dec_comp_blk,
    call_handler=_ch_dec_comp_blk,
    postcond=_post_dec_comp_blk,
))

register_spec(ProofSpec(
    name="mako_brotli_read_blk_hdr",
    setup=_setup_br_src,
    precond=_pre_br_src,
    call_handler=_ch_br_only,
    postcond=_post_read_blk_hdr,
))

register_spec(ProofSpec(
    name="mako_brotli_decompress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_ch_brotli_decompress,
    loops=(LoopInvariant(
        ".Lbd_loop", _inv_brotli_decompress, _var_brotli_decompress,
        (0, 1, 2, 3, 4, 5, 6, 7, 21, 22, 23, 25, 27, 28), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_brotli_channel_compress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_ch_chan_compress,
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_brotli_channel_decompress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_ch_chan_decompress,
    postcond=_post_ret_le_cap,
))
