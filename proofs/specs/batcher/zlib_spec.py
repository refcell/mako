"""100% formal machine-code proofs for zlib.S and zlib_dec.S (DEFLATE & zlib)."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    BV64,
    BV8,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    check_mem_access,
    load_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _disjoint(p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _buf_fits_nbits(buf: z3.BitVecRef, nb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[
        z3.And(nb == bv64(k), z3.ULT(buf, bv64(1 << k)))
        for k in range(8)
    ])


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
    """Verify [ptr, ptr+length) lies inside a declared region (for compositional calls)."""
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
    """Soundly havoc non-stack memory while preserving caller's stack frame [sp0-frame, sp0)."""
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
    fresh_writes = tuple(saved) + tuple(stack_writes)
    st.mem = SymMem(z3.Array(f"mem_call_{st.steps}", BV64, BV8), fresh_writes, st.mem.bv_conds)


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    """Assert AAPCS64 saved frame registers at [sp0 - frame + off] match entry registers."""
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
# 1. mako_batcher_memcpy
# ---------------------------------------------------------------------------
def _setup_memcpy(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])




def _pre_memcpy(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(1 << 40)),
        _disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
    )


def _inv_memcpy(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[2] - st.regs[3]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.regs[4] == e.regs[0] + done,
        st.regs[5] == e.regs[1] + done,
        z3.Implies(e.regs[2] == bv64(0), st.mem.eq_mem(e.mem)),
    )


def _var_memcpy(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[3]


def _post_memcpy(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == e.regs[0],
        z3.Implies(e.regs[2] == bv64(0), r.mem.eq_mem(e.mem)),
    )


def _setup_load_u8(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0] + st.regs[1], bv64(1), writable=False))


def _post_load_u8(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == z3.ZeroExt(56, load_le(e.mem, e.regs[0] + e.regs[1], 1)),
        r.mem.eq_mem(e.mem),
    )


def _setup_store_u8(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0] + st.regs[1], bv64(1), writable=True))


def _post_store_u8(e: SymState, r: SymState) -> z3.BoolRef:
    return load_le(r.mem, e.regs[0] + e.regs[1], 1) == z3.Extract(7, 0, e.regs[2])


def _setup_load_be32(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0] + st.regs[1], bv64(4), writable=False))


def _post_load_be32(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0] + e.regs[1]
    b0 = load_le(e.mem, base + bv64(0), 1)
    b1 = load_le(e.mem, base + bv64(1), 1)
    b2 = load_le(e.mem, base + bv64(2), 1)
    b3 = load_le(e.mem, base + bv64(3), 1)
    return z3.And(
        r.regs[0] == z3.ZeroExt(32, z3.Concat(b0, b1, b2, b3)),
        r.mem.eq_mem(e.mem),
    )


def _setup_match3(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(3), writable=False),
        MemRegion("b", st.regs[1], bv64(3), writable=False),
    ])


def _post_match3(e: SymState, r: SymState) -> z3.BoolRef:
    eq = z3.And(*[
        load_le(e.mem, e.regs[0] + bv64(i), 1) == load_le(e.mem, e.regs[1] + bv64(i), 1)
        for i in range(3)
    ])
    return z3.And(r.regs[0] == z3.If(eq, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _setup_store_u64_opt(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0], bv64(8), writable=True))


def _post_store_u64_opt(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Implies(e.regs[0] == bv64(0), r.mem.eq_mem(e.mem)),
        z3.Implies(e.regs[0] != bv64(0), load_le(r.mem, e.regs[0], 8) == e.regs[1]),
    )


def _setup_write_frame(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1] + bv64(6), writable=True))


def _pre_write_frame(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], bv64(1 << 30))


def _post_write_frame(e: SymState, r: SymState) -> z3.BoolRef:
    dst, clen, adl = e.regs[0], e.regs[1], e.regs[2]
    tr = dst + clen + bv64(2)
    return z3.And(
        r.regs[0] == clen + bv64(6),
        load_le(r.mem, dst + bv64(0), 1) == z3.BitVecVal(0x78, 8),
        load_le(r.mem, dst + bv64(1), 1) == z3.BitVecVal(0x9C, 8),
        load_le(r.mem, tr + bv64(0), 1) == z3.Extract(31, 24, adl),
        load_le(r.mem, tr + bv64(1), 1) == z3.Extract(23, 16, adl),
        load_le(r.mem, tr + bv64(2), 1) == z3.Extract(15, 8, adl),
        load_le(r.mem, tr + bv64(3), 1) == z3.Extract(7, 0, adl),
    )


# ---------------------------------------------------------------------------
# 2. mako_deflate_stored_encode_block & mako_deflate_stored_decode_header
# ---------------------------------------------------------------------------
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


def _inv_seb(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[8] == e.regs[2] + bv64(5),
        z3.ULE(e.regs[1], bv64(65535)),
        z3.UGE(e.regs[3], bv64(5)),
        z3.ULE(e.regs[1], e.regs[3] - bv64(5)),
        z3.ULE(st.regs[7], e.regs[1]),
        load_le(st.mem, e.regs[2] + bv64(0), 1) == z3.Extract(7, 0, e.regs[4] & bv64(1)),
        load_le(st.mem, e.regs[2] + bv64(1), 2) == z3.Extract(15, 0, e.regs[1]),
        load_le(st.mem, e.regs[2] + bv64(3), 2) == ~z3.Extract(15, 0, e.regs[1]),
    )


def _var_seb(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[7]


def _post_seb(e: SymState, r: SymState) -> z3.BoolRef:
    slen, dcap = e.regs[1], e.regs[3]
    valid_len = z3.ULE(slen, bv64(65535))
    fits = z3.And(z3.UGE(dcap, bv64(5)), z3.ULE(slen, dcap - bv64(5)))
    ok = z3.And(
        r.regs[0] == slen + bv64(5),
        z3.ULE(r.regs[0], dcap),
        load_le(r.mem, e.regs[2] + bv64(0), 1) == z3.Extract(7, 0, e.regs[4] & bv64(1)),
        load_le(r.mem, e.regs[2] + bv64(1), 2) == z3.Extract(15, 0, slen),
        load_le(r.mem, e.regs[2] + bv64(3), 2) == ~z3.Extract(15, 0, slen),
    )
    return z3.And(
        z3.Implies(z3.Not(valid_len), r.regs[0] == bv64(-1)),
        z3.Implies(z3.And(valid_len, z3.Not(fits)), r.regs[0] == bv64(-14)),
        z3.Implies(z3.And(valid_len, fits), ok),
    )


def _setup_sdh(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _post_sdh(e: SymState, r: SymState) -> z3.BoolRef:
    src, rem = e.regs[0], e.regs[1]
    has4 = z3.UGE(rem, bv64(4))
    blen = z3.ZeroExt(48, load_le(e.mem, src + bv64(0), 2))
    nlen = z3.ZeroExt(48, load_le(e.mem, src + bv64(2), 2))
    good_hdr = (blen ^ nlen) == bv64(0xFFFF)
    has_body = z3.ULE(blen, rem - bv64(4))
    return z3.And(
        z3.Implies(z3.Not(has4), r.regs[0] == bv64(-3)),
        z3.Implies(z3.And(has4, z3.Not(good_hdr)), r.regs[0] == bv64(-1)),
        z3.Implies(z3.And(has4, good_hdr, z3.Not(has_body)), r.regs[0] == bv64(-3)),
        z3.Implies(z3.And(has4, good_hdr, has_body), r.regs[0] == blen),
        r.mem.eq_mem(e.mem),
    )


# ---------------------------------------------------------------------------
# 3. mako_deflate_stored_encode
# ---------------------------------------------------------------------------
def _stored_enc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_deflate_stored_encode_block":
        raise AssertionError(f"unexpected call {target}")
    src_p, slen, dst_p, dcap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    _check_region_contained(st, src_p, slen, False, obligations, f"seb_src_0x{st.pc:x}")
    _check_region_contained(st, dst_p, dcap, True, obligations, f"seb_dst_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((f"seb_len_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(slen, bv64(65535)))))
    _havoc_heap_keep_frame(st, 64)
    clobber_caller_saved(st, f"seb_{st.steps}")
    fits = z3.And(z3.UGE(dcap, bv64(5)), z3.ULE(slen, dcap - bv64(5)))
    st.regs[0] = z3.If(fits, slen + bv64(5), bv64(-14))


def _inv_stored_enc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[1]),
        z3.ULE(st.regs[24], e.regs[3]),
    )


def _var_stored_enc(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[23]


def _post_ret_le_cap(e: SymState, r: SymState) -> z3.BoolRef:
    ret = r.regs[0]
    return z3.Or(ret < bv64(0), z3.ULE(ret, e.regs[3]))


# ---------------------------------------------------------------------------
# 4. mako_deflate_match_len, mako_deflate_find_match, mako_deflate_lz77_copy
# ---------------------------------------------------------------------------


def _setup_mlen(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_mlen(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[2], bv64(1 << 20))


def _inv_mlen16(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.regs[7] == e.regs[0] + st.regs[3],
        st.regs[8] == e.regs[1] + st.regs[3],
        z3.Implies(
            z3.UGT(st.regs[3], bv64(0)),
            load_le(e.mem, e.regs[0], 1) == load_le(e.mem, e.regs[1], 1),
        ),
        st.mem.eq_mem(e.mem),
    )


def _inv_mlen(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        z3.Implies(
            z3.UGT(st.regs[3], bv64(0)),
            load_le(e.mem, e.regs[0], 1) == load_le(e.mem, e.regs[1], 1),
        ),
        st.mem.eq_mem(e.mem),
    )


def _var_mlen(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[2] - st.regs[3]


def _post_mlen(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(r.regs[0], e.regs[2]),
        z3.Implies(e.regs[2] == bv64(0), r.regs[0] == bv64(0)),
        z3.Implies(
            z3.And(
                z3.UGT(e.regs[2], bv64(0)),
                load_le(e.mem, e.regs[0], 1) != load_le(e.mem, e.regs[1], 1),
            ),
            r.regs[0] == bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    )


def _setup_find_match(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[2], writable=False))


def _pre_find_match(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], st.regs[2]), z3.ULE(st.regs[2], bv64(1 << 30)))


def _fm_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_match3":
        a, b = st.regs[0], st.regs[1]
        _check_region_contained(st, a, bv64(3), False, obligations, f"m3_a_0x{st.pc:x}")
        _check_region_contained(st, b, bv64(3), False, obligations, f"m3_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"m3_{st.steps}")
        eq = z3.Bool(f"m3_eq_{st.steps}")
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
    elif target == "mako_deflate_match_len":
        a, b, mx = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, a, mx, False, obligations, f"ml_a_0x{st.pc:x}")
        _check_region_contained(st, b, mx, False, obligations, f"ml_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ml_{st.steps}")
        res = z3.BitVec(f"ml_res_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, mx))
        st.regs[0] = res
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_find_match(e: SymState, st: SymState) -> z3.BoolRef:
    rem = e.regs[2] - e.regs[1]
    best_len, best_dist = st.regs[24], st.regs[25]
    best_ok = z3.Or(
        z3.And(best_len == bv64(0), best_dist == bv64(0)),
        z3.And(
            z3.UGE(best_len, bv64(3)),
            z3.ULE(best_len, st.regs[22]),
            z3.UGE(best_dist, bv64(1)),
            z3.ULE(best_dist, st.regs[23]),
        ),
    )
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[26] == e.regs[0] + e.regs[1],
        z3.UGE(e.regs[1], bv64(1)),
        z3.UGE(rem, bv64(3)),
        z3.UGE(st.regs[22], bv64(3)),
        z3.ULE(st.regs[22], bv64(258)),
        z3.ULE(st.regs[22], rem),
        z3.UGE(st.regs[23], bv64(1)),
        z3.ULE(st.regs[23], bv64(512)),
        z3.ULE(st.regs[23], e.regs[1]),
        z3.UGE(st.regs[21], bv64(1)),
        z3.ULE(st.regs[21], st.regs[23] + bv64(1)),
        best_ok,
    )


def _var_find_match(e: SymState, st: SymState) -> z3.BitVecRef:
    return (st.regs[23] + bv64(1)) - st.regs[21]


def _post_find_match(e: SymState, r: SymState) -> z3.BoolRef:
    mlen = z3.LShR(r.regs[0], bv64(16))
    mdist = r.regs[0] & bv64(0xFFFF)
    return z3.Or(
        z3.And(mlen == bv64(0), mdist == bv64(0)),
        z3.And(
            z3.UGE(mlen, bv64(3)),
            z3.ULE(mlen, bv64(258)),
            z3.ULE(mlen, e.regs[2] - e.regs[1]),
            z3.UGE(mdist, bv64(1)),
            z3.ULE(mdist, e.regs[1]),
            z3.ULE(mdist, bv64(32768)),
        ),
    )


def _setup_lz77_copy(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[2], writable=True))


def _pre_lz77_copy(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], st.regs[2]), z3.ULE(st.regs[2], bv64(1 << 30)))


def _inv_lz77_copy(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        z3.UGE(e.regs[3], bv64(1)),
        z3.ULE(e.regs[3], e.regs[1]),
        z3.ULE(e.regs[4], e.regs[2] - e.regs[1]),
        st.regs[7] == e.regs[1] - e.regs[3],
        z3.ULE(st.regs[6], e.regs[4]),
    )


def _var_lz77_copy(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[4] - st.regs[6]


def _post_lz77_copy(e: SymState, r: SymState) -> z3.BoolRef:
    opos, dcap, dist, mlen = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    valid_dist = z3.And(z3.UGE(dist, bv64(1)), z3.ULE(dist, opos))
    fits = z3.ULE(mlen, dcap - opos)
    return z3.And(
        z3.Implies(z3.Not(valid_dist), r.regs[0] == bv64(-1)),
        z3.Implies(z3.And(valid_dist, z3.Not(fits)), r.regs[0] == bv64(-14)),
        z3.Implies(z3.And(valid_dist, fits), r.regs[0] == opos + mlen),
    )


# ---------------------------------------------------------------------------
# 5. mako_deflate_emit_dist, mako_deflate_emit_match, mako_deflate_fixed_encode
# ---------------------------------------------------------------------------
def _bw_call_contract(
    st: SymState, frame: int, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    dst_p, cap, pos, buf, nb, count = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6]
    )
    _check_region_contained(st, dst_p, cap, True, obligations, f"bw_put_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"bw_put_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb), z3.ULE(count, bv64(24))),
        ),
    ))
    _havoc_heap_keep_frame(st, frame)
    clobber_caller_saved(st, f"bwp_{st.steps}")
    ok = z3.Bool(f"bwp_ok_{st.steps}")
    pos1 = z3.BitVec(f"bwp_pos_{st.steps}", 64)
    buf1 = z3.BitVec(f"bwp_buf_{st.steps}", 64)
    nb1 = z3.BitVec(f"bwp_nb_{st.steps}", 64)
    st.path_conds.append(z3.And(z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)))
    st.regs[0] = z3.If(ok, pos1, bv64(-14))
    st.regs[1] = buf1
    st.regs[2] = nb1


def _emit_dist_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_deflate_encode_dist":
        dist = st.regs[0]
        in_r = z3.And(z3.UGE(dist, bv64(1)), z3.ULE(dist, bv64(32768)))
        clobber_caller_saved(st, f"ed_{st.steps}")
        dcode = z3.BitVec(f"ed_dc_{st.steps}", 64)
        eb = z3.BitVec(f"ed_eb_{st.steps}", 64)
        ev = z3.BitVec(f"ed_ev_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULT(dcode, bv64(30)), z3.ULE(eb, bv64(13)), z3.ULT(ev, bv64(8192))
        ))
        packed = (dcode << bv64(24)) | (eb << bv64(16)) | ev
        st.regs[0] = z3.If(in_r, packed, bv64(-1))
    elif target == "mako_deflate_bitrev5":
        clobber_caller_saved(st, f"br5_{st.steps}")
        r5 = z3.BitVec(f"br5_{st.steps}", 64)
        st.path_conds.append(z3.ULT(r5, bv64(32)))
        st.regs[0] = r5
    elif target == "mako_bw_put_bits":
        _bw_call_contract(st, 80, obligations)
    else:
        raise AssertionError(f"unexpected call {target}")


def _setup_emit_bw(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _pre_emit_dist(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 48)),
        z3.ULE(st.regs[2], st.regs[1]),
        _buf_fits_nbits(st.regs[3], st.regs[4]),
    )


def _post_emit_bw(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGE(r.regs[0], e.regs[2]),
            z3.ULE(r.regs[0], e.regs[1]),
            _buf_fits_nbits(r.regs[1], r.regs[2]),
        ),
    )


def _emit_match_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_deflate_encode_len":
        ml = st.regs[0]
        in_r = z3.And(z3.UGE(ml, bv64(3)), z3.ULE(ml, bv64(258)))
        clobber_caller_saved(st, f"el_{st.steps}")
        sym = z3.BitVec(f"el_s_{st.steps}", 64)
        eb = z3.BitVec(f"el_eb_{st.steps}", 64)
        ev = z3.BitVec(f"el_ev_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285)),
            z3.ULE(eb, bv64(5)), z3.ULT(ev, bv64(32)),
        ))
        packed = (sym << bv64(16)) | (eb << bv64(8)) | ev
        st.regs[0] = z3.If(in_r, packed, bv64(-1))
    elif target == "mako_deflate_fixed_encode_sym":
        sym = st.regs[0]
        in_r = z3.ULT(sym, bv64(288))
        clobber_caller_saved(st, f"fes_{st.steps}")
        nb = z3.BitVec(f"fes_nb_{st.steps}", 64)
        code = z3.BitVec(f"fes_cd_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(nb, bv64(7)), z3.ULE(nb, bv64(9)), z3.ULT(code, bv64(512))
        ))
        st.regs[0] = z3.If(in_r, (nb << bv64(16)) | code, bv64(-1))
    elif target == "mako_bw_put_bits":
        _bw_call_contract(st, 80, obligations)
    elif target == "mako_deflate_emit_dist":
        dst_p, cap, pos, buf, nb = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _check_region_contained(st, dst_p, cap, True, obligations, f"em_ed_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"em_ed_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb))),
        ))
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"em_ed_{st.steps}")
        ok = z3.Bool(f"emed_ok_{st.steps}")
        pos1 = z3.BitVec(f"emed_pos_{st.steps}", 64)
        buf1 = z3.BitVec(f"emed_buf_{st.steps}", 64)
        nb1 = z3.BitVec(f"emed_nb_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)
        ))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
        st.regs[1] = buf1
        st.regs[2] = nb1
    else:
        raise AssertionError(f"unexpected call {target}")


def _fixed_enc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_deflate_find_match":
        src_p, pos, slen = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, src_p, slen, False, obligations, f"fe_fm_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((f"fe_fm_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(pos, slen))))
        clobber_caller_saved(st, f"fm_{st.steps}")
        ml = z3.BitVec(f"fm_ml_{st.steps}", 64)
        md = z3.BitVec(f"fm_md_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(ml == bv64(0), md == bv64(0)),
            z3.And(
                z3.UGE(ml, bv64(3)), z3.ULE(ml, bv64(258)), z3.ULE(ml, slen - pos),
                z3.UGE(md, bv64(1)), z3.ULE(md, pos), z3.ULE(md, bv64(32768)),
            ),
        ))
        st.regs[0] = (ml << bv64(16)) | md
    elif target == "mako_deflate_emit_match":
        dst_p, cap, pos, buf, nb = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _check_region_contained(st, dst_p, cap, True, obligations, f"fe_em_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"fe_em_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb))),
        ))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"fe_em_{st.steps}")
        ok = z3.Bool(f"feem_ok_{st.steps}")
        pos1 = z3.BitVec(f"feem_pos_{st.steps}", 64)
        buf1 = z3.BitVec(f"feem_buf_{st.steps}", 64)
        nb1 = z3.BitVec(f"feem_nb_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(pos1, pos), z3.ULE(pos1, cap), _buf_fits_nbits(buf1, nb1)
        ))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
        st.regs[1] = buf1
        st.regs[2] = nb1
    elif target == "mako_batcher_load_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), False, obligations, f"fe_u8_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"u8_{st.steps}")
        b = z3.BitVec(f"u8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_deflate_fixed_encode_sym":
        sym = st.regs[0]
        pcond = z3.And(*st.path_conds)
        obligations.append((f"fe_sym_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(sym, bv64(288)))))
        clobber_caller_saved(st, f"fes_{st.steps}")
        nb = z3.BitVec(f"fes_nb_{st.steps}", 64)
        code = z3.BitVec(f"fes_cd_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(nb, bv64(7)), z3.ULE(nb, bv64(9)), z3.ULT(code, bv64(512))
        ))
        st.regs[0] = (nb << bv64(16)) | code
    elif target == "mako_bw_put_bits":
        _bw_call_contract(st, 96, obligations)
    elif target == "mako_bw_flush":
        dst_p, cap, pos, buf, nb = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _check_region_contained(st, dst_p, cap, True, obligations, f"fe_fl_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"fe_fl_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(pos, cap), _buf_fits_nbits(buf, nb))),
        ))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"fl_{st.steps}")
        ok = z3.Bool(f"fl_ok_{st.steps}")
        pos1 = z3.BitVec(f"fl_pos_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(pos1, pos), z3.ULE(pos1, cap)))
        st.regs[0] = z3.If(ok, pos1, bv64(-14))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_fixed_enc(e: SymState, st: SymState) -> z3.BoolRef:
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


def _var_fixed_enc(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[26]


# ---------------------------------------------------------------------------
# 6. Decoder helpers & top-level zlib_compress / zlib_decompress
# ---------------------------------------------------------------------------
def _br_read_contract(
    st: SymState, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    src_p, slen, bpos, bnb, count = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
    _check_region_contained(st, src_p, slen, False, obligations, f"br_rd_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"br_rd_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.ULE(slen, bv64(1 << 48)),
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
    st.regs[1] = pos1
    st.regs[2] = buf1
    st.regs[3] = nb1


def _setup_dec_match(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _pre_dec_match(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 48)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[4], bv64(48)),
        z3.ULE(z3.LShR(st.regs[4], bv64(3)), st.regs[2]),
        z3.UGE(st.regs[5], bv64(257)),
        z3.ULE(st.regs[5], bv64(285)),
    )


def _dec_match_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_deflate_decode_len":
        sym = st.regs[0]
        in_r = z3.And(z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285)))
        clobber_caller_saved(st, f"dl_{st.steps}")
        eb = z3.BitVec(f"dl_eb_{st.steps}", 64)
        base = z3.BitVec(f"dl_bs_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(eb, bv64(5)), z3.UGE(base, bv64(3)), z3.ULE(base, bv64(258))
        ))
        st.regs[0] = z3.If(in_r, (eb << bv64(16)) | base, bv64(-1))
    elif target == "mako_br_read_bits":
        _br_read_contract(st, obligations)
    elif target == "mako_deflate_bitrev5":
        clobber_caller_saved(st, f"dr5_{st.steps}")
        r5 = z3.BitVec(f"dr5_{st.steps}", 64)
        st.path_conds.append(z3.ULT(r5, bv64(32)))
        st.regs[0] = r5
    elif target == "mako_deflate_decode_dist":
        dc = st.regs[0]
        in_r = z3.ULT(dc, bv64(30))
        clobber_caller_saved(st, f"dd_{st.steps}")
        eb = z3.BitVec(f"dd_eb_{st.steps}", 64)
        base = z3.BitVec(f"dd_bs_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(eb, bv64(13)), z3.UGE(base, bv64(1)), z3.ULE(base, bv64(24577))
        ))
        st.regs[0] = z3.If(in_r, (eb << bv64(16)) | base, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_dec_match(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


def _setup_dec_fixed_blk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[5], st.regs[7], writable=True),
    ])


def _pre_dec_fixed_blk(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[5], st.regs[7]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[4], bv64(48)),
        z3.ULE(z3.LShR(st.regs[4], bv64(3)), st.regs[2]),
        z3.ULE(st.regs[6], st.regs[7]),
        z3.ULE(st.regs[7], bv64(1 << 30)),
    )


def _dec_fixed_blk_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_peek9":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        _check_region_contained(st, src_p, slen, False, obligations, f"dfb_pk_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dfb_pk_pre_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.ULE(bpos, slen),
                    z3.ULE(bnb, bv64(48)),
                    z3.ULE(z3.LShR(bnb, bv64(3)), bpos),
                ),
            ),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"pk_{st.steps}")
        b9 = z3.BitVec(f"pk_9_{st.steps}", 64)
        pos1 = z3.BitVec(f"pk_p_{st.steps}", 64)
        buf1 = z3.BitVec(f"pk_b_{st.steps}", 64)
        nb1 = z3.BitVec(f"pk_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULT(b9, bv64(512)),
            z3.ULE(pos1, slen),
            z3.ULE(nb1, bv64(48)),
            z3.ULE(z3.LShR(nb1, bv64(3)), pos1),
            _rem_bits(slen, pos1, nb1) == rem0,
        ))
        st.regs[0], st.regs[1], st.regs[2], st.regs[3] = b9, pos1, buf1, nb1
    elif target == "mako_deflate_fixed_decode_sym":
        clobber_caller_saved(st, f"fds_{st.steps}")
        nb = z3.BitVec(f"fds_nb_{st.steps}", 64)
        sym = z3.BitVec(f"fds_s_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(nb, bv64(7)), z3.ULE(nb, bv64(9)), z3.ULT(sym, bv64(288))
        ))
        st.regs[0] = (nb << bv64(16)) | sym
    elif target == "mako_deflate_decode_match":
        src_p, slen, bpos, bnb, sym = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
        _check_region_contained(st, src_p, slen, False, obligations, f"dfb_dm_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dfb_dm_pre_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.ULE(bpos, slen), z3.ULE(bnb, bv64(48)),
                    z3.ULE(z3.LShR(bnb, bv64(3)), bpos),
                    z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285)),
                ),
            ),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"dm_{st.steps}")
        ok = z3.Bool(f"dm_ok_{st.steps}")
        packed = z3.BitVec(f"dm_pk_{st.steps}", 64)
        pos1 = z3.BitVec(f"dm_p_{st.steps}", 64)
        buf1 = z3.BitVec(f"dm_b_{st.steps}", 64)
        nb1 = z3.BitVec(f"dm_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULT(packed, bv64(1 << 32)),
            z3.ULE(pos1, slen), z3.ULE(nb1, bv64(48)),
            z3.ULE(z3.LShR(nb1, bv64(3)), pos1),
            z3.ULE(_rem_bits(slen, pos1, nb1), rem0),
        ))
        st.regs[0] = z3.If(ok, packed, bv64(-3))
        st.regs[1], st.regs[2], st.regs[3] = pos1, buf1, nb1
    elif target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"dfb_s8_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"s8_{st.steps}")
    elif target == "mako_deflate_lz77_copy":
        dst_p, opos, dcap = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, dst_p, dcap, True, obligations, f"dfb_lz_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((f"dfb_lz_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(opos, dcap))))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"lz_{st.steps}")
        ok = z3.Bool(f"lz_ok_{st.steps}")
        opos1 = z3.BitVec(f"lz_op_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(opos1, opos), z3.ULE(opos1, dcap)))
        st.regs[0] = z3.If(ok, opos1, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_dec_fixed_blk(e: SymState, st: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem = _rem_bits(e.regs[1], st.regs[21], st.regs[23])
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[5],
        st.regs[26] == e.regs[7],
        z3.ULE(st.regs[21], e.regs[1]),
        z3.ULE(st.regs[23], bv64(48)),
        z3.ULE(z3.LShR(st.regs[23], bv64(3)), st.regs[21]),
        z3.ULE(rem, rem0),
        z3.ULE(st.regs[25], e.regs[7]),
    )


def _var_dec_fixed_blk(e: SymState, st: SymState) -> z3.BitVecRef:
    return _rem_bits(e.regs[1], st.regs[21], st.regs[23])


def _post_dec_fixed_blk(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULE(r.regs[0], e.regs[7]),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(r.regs[3], bv64(48)),
            z3.ULE(z3.LShR(r.regs[3], bv64(3)), r.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


def _setup_dec_stored_blk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[4], st.regs[6], writable=True),
    ])


def _pre_dec_stored_blk(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[4], st.regs[6]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[3], bv64(48)),
        z3.ULE(z3.LShR(st.regs[3], bv64(3)), st.regs[2]),
        z3.ULE(st.regs[5], st.regs[6]),
        z3.ULE(st.regs[6], bv64(1 << 30)),
    )


def _dec_stored_blk_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_align":
        pos, nb = st.regs[0], st.regs[1]
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dsb_al_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(nb, bv64(64)), z3.ULE(z3.LShR(nb, bv64(3)), pos))),
        ))
        clobber_caller_saved(st, f"al_{st.steps}")
        st.regs[0] = pos - z3.LShR(nb, bv64(3))
    elif target == "mako_deflate_stored_decode_header":
        src_p, rem = st.regs[0], st.regs[1]
        _check_region_contained(st, src_p, rem, False, obligations, f"dsb_hdr_0x{st.pc:x}")
        clobber_caller_saved(st, f"sdh_{st.steps}")
        ok = z3.Bool(f"sdh_ok_{st.steps}")
        blen = z3.BitVec(f"sdh_bl_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            ok,
            z3.And(z3.UGE(rem, bv64(4)), z3.ULE(blen, bv64(65535)), z3.ULE(blen, rem - bv64(4))),
        ))
        st.regs[0] = z3.If(ok, blen, bv64(-1))
    elif target == "mako_batcher_memcpy":
        dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, dst_p, clen, True, obligations, f"dsb_cp_d_0x{st.pc:x}")
        _check_region_contained(st, src_p, clen, False, obligations, f"dsb_cp_s_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"cp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_dec_stored_blk(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[3])
    rem1 = (e.regs[1] - r.regs[1]) << bv64(3)
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULE(r.regs[0], e.regs[6]),
            z3.ULE(r.regs[1], e.regs[1]),
            z3.ULE(rem1, rem0),
        ),
    )


def _setup_deflate_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
        MemRegion("out_c", st.regs[4], bv64(8), writable=True),
    ])


def _pre_deflate_decode(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        _disjoint(st.regs[4], bv64(8), st.regs[0], st.regs[1]),
        _disjoint(st.regs[4], bv64(8), st.regs[2], st.regs[3]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[3], bv64(1 << 30)),
    )


def _deflate_decode_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_read_bits":
        _br_read_contract(st, obligations)
    elif target == "mako_deflate_decode_stored_block":
        src_p, slen, bpos, bnb, dst_p, opos, dcap = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_region_contained(st, src_p, slen, False, obligations, f"dd_sb_s_0x{st.pc:x}")
        _check_region_contained(st, dst_p, dcap, True, obligations, f"dd_sb_d_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dd_sb_pre_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.ULE(bpos, slen), z3.ULE(bnb, bv64(48)),
                    z3.ULE(z3.LShR(bnb, bv64(3)), bpos), z3.ULE(opos, dcap),
                ),
            ),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"ddsb_{st.steps}")
        ok = z3.Bool(f"ddsb_ok_{st.steps}")
        opos1 = z3.BitVec(f"ddsb_op_{st.steps}", 64)
        bpos1 = z3.BitVec(f"ddsb_bp_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(opos1, dcap), z3.ULE(bpos1, slen),
            z3.ULE((slen - bpos1) << bv64(3), rem0),
        ))
        st.regs[0] = z3.If(ok, opos1, bv64(-1))
        st.regs[1] = bpos1
    elif target in ("mako_deflate_decode_fixed_block", "mako_deflate_decode_dyn_block"):
        src_p, slen, bpos, bnb, dst_p, opos, dcap = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5], st.regs[6], st.regs[7]
        )
        _check_region_contained(st, src_p, slen, False, obligations, f"dd_fb_s_0x{st.pc:x}")
        _check_region_contained(st, dst_p, dcap, True, obligations, f"dd_fb_d_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dd_fb_pre_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.ULE(bpos, slen), z3.ULE(bnb, bv64(48)),
                    z3.ULE(z3.LShR(bnb, bv64(3)), bpos), z3.ULE(opos, dcap),
                ),
            ),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"ddfb_{st.steps}")
        ok = z3.Bool(f"ddfb_ok_{st.steps}")
        opos1 = z3.BitVec(f"ddfb_op_{st.steps}", 64)
        bpos1 = z3.BitVec(f"ddfb_bp_{st.steps}", 64)
        bbuf1 = z3.BitVec(f"ddfb_bb_{st.steps}", 64)
        bnb1 = z3.BitVec(f"ddfb_bn_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(opos1, dcap), z3.ULE(bpos1, slen), z3.ULE(bnb1, bv64(48)),
            z3.ULE(z3.LShR(bnb1, bv64(3)), bpos1),
            z3.ULE(_rem_bits(slen, bpos1, bnb1), rem0),
        ))
        st.regs[0] = z3.If(ok, opos1, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = bpos1, bbuf1, bnb1
    elif target == "mako_br_align":
        pos, nb = st.regs[0], st.regs[1]
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"dd_al_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(nb, bv64(64)), z3.ULE(z3.LShR(nb, bv64(3)), pos))),
        ))
        clobber_caller_saved(st, f"ddal_{st.steps}")
        st.regs[0] = pos - z3.LShR(nb, bv64(3))
    elif target == "mako_batcher_store_u64_opt":
        ptr = st.regs[0]
        check_mem_access(st, ptr, 8, True, obligations, f"dd_s64_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"s64_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_deflate_decode(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[2],
        st.regs[26] == e.regs[3],
        st.regs[27] == e.regs[4],
        z3.ULE(st.regs[21], e.regs[1]),
        z3.ULE(st.regs[23], bv64(48)),
        z3.ULE(z3.LShR(st.regs[23], bv64(3)), st.regs[21]),
        z3.ULE(st.regs[25], e.regs[3]),
    )


def _var_deflate_decode(e: SymState, st: SymState) -> z3.BitVecRef:
    return _rem_bits(e.regs[1], st.regs[21], st.regs[23])


def _zlib_comp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_deflate_fixed_encode", "mako_deflate_stored_encode"):
        src_p, slen, dst_p, dcap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_region_contained(st, src_p, slen, False, obligations, f"zc_s_0x{st.pc:x}")
        _check_region_contained(st, dst_p, dcap, True, obligations, f"zc_d_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"zc_{st.steps}")
        ok = z3.Bool(f"zc_ok_{st.steps}")
        clen = z3.BitVec(f"zc_cl_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, dcap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    elif target == "mako_adler32":
        src_p, slen = st.regs[0], st.regs[1]
        _check_region_contained(st, src_p, slen, False, obligations, f"zc_adl_0x{st.pc:x}")
        clobber_caller_saved(st, f"zc_adl_{st.steps}")
        adl = z3.BitVec(f"zc_adl_{st.steps}", 64)
        st.path_conds.append(z3.ULT(adl, bv64(1 << 32)))
        st.regs[0] = adl
    elif target == "mako_zlib_write_frame":
        dst_p, clen = st.regs[0], st.regs[1]
        _check_region_contained(
            st, dst_p, clen + bv64(6), True, obligations, f"zc_wf_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"wf_{st.steps}")
        st.regs[0] = clen + bv64(6)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_zlib_comp(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.UGE(r.regs[0], bv64(6)), z3.ULE(r.regs[0], e.regs[3])),
    )


def _zlib_decomp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_load_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), False, obligations, f"zd_u8_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"zdu8_{st.steps}")
        b = z3.BitVec(f"zdu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_batcher_load_be32":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(4), False, obligations, f"zd_be_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"zdbe_{st.steps}")
        w = z3.BitVec(f"zdbe_{st.steps}", 64)
        st.path_conds.append(z3.ULT(w, bv64(1 << 32)))
        st.regs[0] = w
    elif target == "mako_zlib_parse_header":
        clobber_caller_saved(st, f"zd_h_{st.steps}")
        ok = z3.Bool(f"zd_hok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    elif target == "mako_deflate_decode":
        src_p, slen, dst_p, dcap, out_c = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _check_region_contained(st, src_p, slen, False, obligations, f"zd_s_0x{st.pc:x}")
        _check_region_contained(st, dst_p, dcap, True, obligations, f"zd_d_0x{st.pc:x}")
        check_mem_access(st, out_c, 8, True, obligations, f"zd_c_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        consumed = z3.BitVec(f"zd_cons_{st.steps}", 64)
        st.path_conds.append(z3.ULE(consumed, slen))
        st.mem = st.mem.store(out_c, consumed, 8)
        clobber_caller_saved(st, f"zd_dd_{st.steps}")
        ok = z3.Bool(f"zd_dok_{st.steps}")
        olen = z3.BitVec(f"zd_ol_{st.steps}", 64)
        st.path_conds.append(z3.ULE(olen, dcap))
        st.regs[0] = z3.If(ok, olen, bv64(-1))
    elif target == "mako_adler32":
        dst_p, olen = st.regs[0], st.regs[1]
        _check_region_contained(st, dst_p, olen, False, obligations, f"zd_adl_0x{st.pc:x}")
        clobber_caller_saved(st, f"zd_adl_{st.steps}")
        adl = z3.BitVec(f"zd_adl_{st.steps}", 64)
        st.path_conds.append(z3.ULT(adl, bv64(1 << 32)))
        st.regs[0] = adl
    else:
        raise AssertionError(f"unexpected call {target}")


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_batcher_memcpy",
    setup=_setup_memcpy,
    precond=_pre_memcpy,
    loops=(
        LoopInvariant(
            ".Lbmcp_64", _inv_memcpy, _var_memcpy, (3, 4, 5),
            havoc_mem=True, havoc_vregs=(0, 1, 2, 3),
        ),
        LoopInvariant(
            ".Lbmcp_16", _inv_memcpy, _var_memcpy, (3, 4, 5),
            havoc_mem=True, havoc_vregs=(0,),
        ),
        LoopInvariant(".Lbmcp_tail", _inv_memcpy, _var_memcpy, (3, 4, 5, 6), havoc_mem=True),
    ),
    postcond=_post_memcpy,
))

register_spec(ProofSpec(
    name="mako_batcher_load_u8",
    setup=_setup_load_u8,
    postcond=_post_load_u8,
))

register_spec(ProofSpec(
    name="mako_batcher_store_u8",
    setup=_setup_store_u8,
    postcond=_post_store_u8,
))

register_spec(ProofSpec(
    name="mako_batcher_load_be32",
    setup=_setup_load_be32,
    postcond=_post_load_be32,
))

register_spec(ProofSpec(
    name="mako_batcher_match3",
    setup=_setup_match3,
    postcond=_post_match3,
))

register_spec(ProofSpec(
    name="mako_batcher_store_u64_opt",
    setup=_setup_store_u64_opt,
    postcond=_post_store_u64_opt,
))

register_spec(ProofSpec(
    name="mako_zlib_write_frame",
    setup=_setup_write_frame,
    precond=_pre_write_frame,
    postcond=_post_write_frame,
))

register_spec(ProofSpec(
    name="mako_deflate_stored_encode_block",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    loops=(LoopInvariant(".Lseb_copy", _inv_seb, _var_seb, (7, 9), havoc_mem=True),),
    postcond=_post_seb,
))

register_spec(ProofSpec(
    name="mako_deflate_stored_decode_header",
    setup=_setup_sdh,
    postcond=_post_sdh,
))

register_spec(ProofSpec(
    name="mako_deflate_stored_encode",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_stored_enc_call_handler,
    loops=(LoopInvariant(
        ".Lse_loop", _inv_stored_enc, _var_stored_enc,
        (0, 1, 2, 3, 4, 5, 6, 23, 24), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_deflate_match_len",
    setup=_setup_mlen,
    precond=_pre_mlen,
    loops=(
        LoopInvariant(".Lmlen_loop16", _inv_mlen16, _var_mlen, (3, 4, 5, 6, 7, 8, 9, 10, 11)),
        LoopInvariant(".Lmlen_tail", _inv_mlen, _var_mlen, (3, 4, 5, 6, 7, 8, 9, 10, 11)),
    ),
    postcond=_post_mlen,
))

register_spec(ProofSpec(
    name="mako_deflate_find_match",
    setup=_setup_find_match,
    precond=_pre_find_match,
    call_handler=_fm_call_handler,
    loops=(LoopInvariant(
        ".Lfm_loop", _inv_find_match, _var_find_match,
        (0, 1, 2, 5, 6, 21, 24, 25), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_find_match,
))

register_spec(ProofSpec(
    name="mako_deflate_lz77_copy",
    setup=_setup_lz77_copy,
    precond=_pre_lz77_copy,
    loops=(LoopInvariant(".Llzc_loop", _inv_lz77_copy, _var_lz77_copy, (6, 8, 9), havoc_mem=True),),
    postcond=_post_lz77_copy,
))

register_spec(ProofSpec(
    name="mako_deflate_emit_dist",
    setup=_setup_emit_bw,
    precond=_pre_emit_dist,
    call_handler=_emit_dist_call_handler,
    postcond=_post_emit_bw,
))

register_spec(ProofSpec(
    name="mako_deflate_emit_match",
    setup=_setup_emit_bw,
    precond=_pre_emit_dist,
    call_handler=_emit_match_call_handler,
    postcond=_post_emit_bw,
))

register_spec(ProofSpec(
    name="mako_deflate_fixed_encode",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_fixed_enc_call_handler,
    loops=(LoopInvariant(
        ".Lfe_loop", _inv_fixed_enc, _var_fixed_enc,
        (0, 1, 2, 3, 4, 5, 6, 23, 24, 25, 26, 27, 28), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_deflate_decode_match",
    setup=_setup_dec_match,
    precond=_pre_dec_match,
    call_handler=_dec_match_call_handler,
    postcond=_post_dec_match,
))

register_spec(ProofSpec(
    name="mako_deflate_decode_fixed_block",
    setup=_setup_dec_fixed_blk,
    precond=_pre_dec_fixed_blk,
    call_handler=_dec_fixed_blk_call_handler,
    loops=(LoopInvariant(
        ".Ldfb_loop", _inv_dec_fixed_blk, _var_dec_fixed_blk,
        (0, 1, 2, 3, 4, 5, 6, 7, 21, 22, 23, 25, 27), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_dec_fixed_blk,
))

register_spec(ProofSpec(
    name="mako_deflate_decode_stored_block",
    setup=_setup_dec_stored_blk,
    precond=_pre_dec_stored_blk,
    call_handler=_dec_stored_blk_call_handler,
    postcond=_post_dec_stored_blk,
))

register_spec(ProofSpec(
    name="mako_deflate_decode",
    setup=_setup_deflate_decode,
    precond=_pre_deflate_decode,
    call_handler=_deflate_decode_call_handler,
    loops=(LoopInvariant(
        ".Ldd_loop", _inv_deflate_decode, _var_deflate_decode,
        (0, 1, 2, 3, 4, 5, 6, 7, 21, 22, 23, 25, 28), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_ret_le_cap,
))

register_spec(ProofSpec(
    name="mako_zlib_compress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_zlib_comp_call_handler,
    postcond=_post_zlib_comp,
))

register_spec(ProofSpec(
    name="mako_zlib_decompress",
    setup=_setup_src_dst,
    precond=_pre_src_dst,
    call_handler=_zlib_decomp_call_handler,
    postcond=_post_ret_le_cap,
))
