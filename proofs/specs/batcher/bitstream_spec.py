"""100% formal machine-code proofs for src/batcher/compress/bitstream.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, register_spec


def _buf_fits_nbits(buf: z3.BitVecRef, nb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[
        z3.And(nb == bv64(k), z3.ULT(buf, bv64(1 << k)))
        for k in range(8)
    ])


def _setup_bw(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _pre_bw_base(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 56)),
        z3.ULE(st.regs[2], st.regs[1]),
        _buf_fits_nbits(st.regs[3], st.regs[4]),
    )


def _pre_bw_put_bits(st: SymState) -> z3.BoolRef:
    return z3.And(_pre_bw_base(st), z3.ULE(st.regs[6], bv64(24)))


def _post_bw_put_bits(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, pos0, buf0, nb0 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    val, count = e.regs[5], e.regs[6]
    mask = (bv64(1) << count) - bv64(1)
    comb = buf0 | ((val & mask) << nb0)
    tot = nb0 + count
    nbytes = z3.LShR(tot, bv64(3))
    rem_bits = tot & bv64(7)
    fits = z3.ULE(nbytes, cap - pos0)

    byte_checks = []
    for k in range(3):
        b_exp = z3.Extract(k * 8 + 7, k * 8, comb)
        b_got = load_le(r.mem, dst + pos0 + bv64(k), 1)
        byte_checks.append(z3.Implies(z3.UGT(nbytes, bv64(k)), b_got == b_exp))

    ok_post = z3.And(
        r.regs[0] == pos0 + nbytes,
        z3.ULE(r.regs[0], cap),
        r.regs[1] == z3.LShR(comb, nbytes << bv64(3)),
        r.regs[2] == rem_bits,
        _buf_fits_nbits(r.regs[1], r.regs[2]),
        *byte_checks,
    )
    return z3.And(
        z3.Implies(fits, ok_post),
        z3.Implies(z3.Not(fits), r.regs[0] == bv64(-14)),
    )


def _post_bw_flush(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, pos0, buf0, nb0 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    flush_ok = z3.And(
        r.regs[0] == pos0 + bv64(1),
        load_le(r.mem, dst + pos0, 1) == z3.Extract(7, 0, buf0),
    )
    return z3.And(
        z3.Implies(nb0 == bv64(0), z3.And(r.regs[0] == pos0, r.mem.eq_mem(e.mem))),
        z3.Implies(z3.And(nb0 != bv64(0), z3.ULT(pos0, cap)), flush_ok),
        z3.Implies(z3.And(nb0 != bv64(0), pos0 == cap), r.regs[0] == bv64(-14)),
    )


def _setup_br(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _rem_bits(length: z3.BitVecRef, pos: z3.BitVecRef, nbits: z3.BitVecRef) -> z3.BitVecRef:
    return ((length - pos) << bv64(3)) + nbits


def _pre_br_base(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 56)),
        z3.ULE(st.regs[2], st.regs[1]),
        z3.ULE(st.regs[4], bv64(48)),
        z3.ULE(z3.LShR(st.regs[4], bv64(3)), st.regs[2]),
    )


def _pre_br_read_bits(st: SymState) -> z3.BoolRef:
    return z3.And(_pre_br_base(st), z3.ULE(st.regs[5], bv64(16)))


def _post_br_read_bits(e: SymState, r: SymState) -> z3.BoolRef:
    length, pos0, nb0, count = e.regs[1], e.regs[2], e.regs[4], e.regs[5]
    rem0 = _rem_bits(length, pos0, nb0)
    pos1, nb1 = r.regs[1], r.regs[3]
    rem1 = _rem_bits(length, pos1, nb1)
    has_enough = z3.UGE(rem0, count)
    ok_post = z3.And(
        z3.ULT(r.regs[0], bv64(1) << count),
        z3.ULE(pos1, length),
        z3.ULE(nb1, bv64(48)),
        z3.ULE(z3.LShR(nb1, bv64(3)), pos1),
        rem1 == rem0 - count,
    )
    return z3.And(
        z3.Implies(has_enough, ok_post),
        z3.Implies(z3.Not(has_enough), r.regs[0] == bv64(-3)),
        r.mem.eq_mem(e.mem),
    )


def _post_br_peek9(e: SymState, r: SymState) -> z3.BoolRef:
    length, pos0, nb0 = e.regs[1], e.regs[2], e.regs[4]
    rem0 = _rem_bits(length, pos0, nb0)
    pos1, buf1, nb1 = r.regs[1], r.regs[2], r.regs[3]
    rem1 = _rem_bits(length, pos1, nb1)
    return z3.And(
        r.regs[0] == (buf1 & bv64(0x1FF)),
        z3.ULT(r.regs[0], bv64(512)),
        z3.ULE(pos1, length),
        z3.ULE(nb1, bv64(48)),
        z3.ULE(z3.LShR(nb1, bv64(3)), pos1),
        rem1 == rem0,
        z3.Implies(z3.UGE(rem0, bv64(9)), z3.UGE(nb1, bv64(9))),
        r.mem.eq_mem(e.mem),
    )


def _pre_br_align(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(64)),
        z3.ULE(z3.LShR(st.regs[1], bv64(3)), st.regs[0]),
    )


def _post_br_align(e: SymState, r: SymState) -> z3.BoolRef:
    exp = e.regs[0] - z3.LShR(e.regs[1], bv64(3))
    return z3.And(
        r.regs[0] == exp,
        z3.ULE(r.regs[0], e.regs[0]),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_bw_put_bits",
    setup=_setup_bw,
    precond=_pre_bw_put_bits,
    postcond=_post_bw_put_bits,
))

register_spec(ProofSpec(
    name="mako_bw_flush",
    setup=_setup_bw,
    precond=_pre_bw_base,
    postcond=_post_bw_flush,
))

register_spec(ProofSpec(
    name="mako_br_read_bits",
    setup=_setup_br,
    precond=_pre_br_read_bits,
    postcond=_post_br_read_bits,
))

register_spec(ProofSpec(
    name="mako_br_peek9",
    setup=_setup_br,
    precond=_pre_br_base,
    postcond=_post_br_peek9,
))

register_spec(ProofSpec(
    name="mako_br_align",
    precond=_pre_br_align,
    postcond=_post_br_align,
))
