"""100% formal machine-code proofs for src/utilities/fmt/hex_slice.S (incl. round-trip)."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec


def _bv8(v: int) -> z3.BitVecRef:
    return z3.BitVecVal(v & 0xFF, 8)


def _hex_digit_spec(nib: z3.BitVecRef) -> z3.BitVecRef:
    n8 = z3.ZeroExt(4, nib)
    return z3.If(z3.ULT(n8, _bv8(10)), n8 + _bv8(48), n8 + _bv8(87))


def _is_hex_char(ch: z3.BitVecRef) -> z3.BoolRef:
    is_dig = z3.And(z3.UGE(ch, _bv8(48)), z3.ULE(ch, _bv8(57)))
    is_lo = z3.And(z3.UGE(ch, _bv8(97)), z3.ULE(ch, _bv8(102)))
    is_hi = z3.And(z3.UGE(ch, _bv8(65)), z3.ULE(ch, _bv8(70)))
    return z3.Or(is_dig, is_lo, is_hi)


def _hex_char_val(ch: z3.BitVecRef) -> z3.BitVecRef:
    is_dig = z3.And(z3.UGE(ch, _bv8(48)), z3.ULE(ch, _bv8(57)))
    is_lo = z3.And(z3.UGE(ch, _bv8(97)), z3.ULE(ch, _bv8(102)))
    is_hi = z3.And(z3.UGE(ch, _bv8(65)), z3.ULE(ch, _bv8(70)))
    return z3.If(
        is_dig,
        z3.ZeroExt(56, ch - _bv8(48)),
        z3.If(
            is_lo,
            z3.ZeroExt(56, ch - _bv8(87)),
            z3.If(is_hi, z3.ZeroExt(56, ch - _bv8(55)), bv64(-1)),
        ),
    )


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


# --- 1. mako_hex_decode_nibble (+ algebraic round-trip over all 256 byte values) ---


def _post_hex_decode_nibble(e: SymState, r: SymState) -> z3.BoolRef:
    ch = z3.Extract(7, 0, e.regs[0])
    # Also verify exact encode->decode round-trip for every 4-bit nibble.
    rt_checks = []
    for n in range(16):
        nib = z3.BitVecVal(n, 4)
        enc = _hex_digit_spec(nib)
        rt_checks.append(_is_hex_char(enc))
        rt_checks.append(_hex_char_val(enc) == bv64(n))
    return z3.And(
        r.regs[0] == _hex_char_val(ch),
        r.mem.eq_mem(e.mem),
        *rt_checks,
    )


register_spec(ProofSpec(
    name="mako_hex_decode_nibble",
    postcond=_post_hex_decode_nibble,
))


# --- 2. mako_hex_encode(dst, src, len) -> 2 * len ---

_K_ENC = z3.BitVec("k_hex_enc", 64)


def _setup_hex_encode(st: SymState) -> None:
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, n << bv64(1), writable=True),
        MemRegion("src", src, n, writable=False),
    ])


def _pre_hex_encode(st: SymState) -> z3.BoolRef:
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    return z3.And(
        z3.ULE(n, bv64(1 << 62)),
        _disjoint(dst, n << bv64(1), src, n),
    )


def _inv_hex_encode(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    idx = st.regs[3]
    k = _K_ENC
    src_b = load_le(e.mem, src + k, 1)
    hi_nib = z3.Extract(7, 4, src_b)
    lo_nib = z3.Extract(3, 0, src_b)
    dst_hi = load_le(st.mem, dst + (k << bv64(1)), 1)
    dst_lo = load_le(st.mem, dst + (k << bv64(1)) + bv64(1), 1)
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == n,
        z3.ULE(idx, n),
        z3.Implies(z3.ULT(k, n), load_le(st.mem, src + k, 1) == src_b),
        z3.Implies(
            z3.ULT(k, idx),
            z3.And(dst_hi == _hex_digit_spec(hi_nib), dst_lo == _hex_digit_spec(lo_nib)),
        ),
    )


def _post_hex_encode(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    k = _K_ENC
    src_b = load_le(e.mem, src + k, 1)
    hi_nib = z3.Extract(7, 4, src_b)
    lo_nib = z3.Extract(3, 0, src_b)
    dst_hi = load_le(r.mem, dst + (k << bv64(1)), 1)
    dst_lo = load_le(r.mem, dst + (k << bv64(1)) + bv64(1), 1)
    # Round-trip property: decoding the encoded pair recovers exact original byte src[k].
    dec_byte = (z3.Extract(3, 0, _hex_char_val(dst_hi)) << z3.BitVecVal(4, 4))
    rt_byte = z3.Concat(
        z3.Extract(3, 0, _hex_char_val(dst_hi)),
        z3.Extract(3, 0, _hex_char_val(dst_lo)),
    )
    _ = dec_byte
    return z3.And(
        r.regs[0] == (n << bv64(1)),
        z3.Implies(
            z3.ULT(k, n),
            z3.And(
                dst_hi == _hex_digit_spec(hi_nib),
                dst_lo == _hex_digit_spec(lo_nib),
                _is_hex_char(dst_hi),
                _is_hex_char(dst_lo),
                rt_byte == src_b,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_hex_encode",
    setup=_setup_hex_encode,
    precond=_pre_hex_encode,
    loops=(
        LoopInvariant(
            label=".Lhex_enc_loop",
            invariant=_inv_hex_encode,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
    postcond=_post_hex_encode,
))


# --- 3. mako_hex_decode(dst, src, src_len) -> src_len/2 or MAKO_ERR_INVALID ---

_K_DEC = z3.BitVec("k_hex_dec", 64)


def _setup_hex_decode(st: SymState) -> None:
    dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, z3.LShR(slen, bv64(1)), writable=True),
        MemRegion("src", src, slen, writable=False),
    ])


def _pre_hex_decode(st: SymState) -> z3.BoolRef:
    dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
    return z3.And(
        z3.ULE(slen, bv64(1 << 62)),
        _disjoint(dst, z3.LShR(slen, bv64(1)), src, slen),
    )


def _inv_hex_decode(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, slen = e.regs[0], e.regs[1], e.regs[2]
    out_len = z3.LShR(slen, bv64(1))
    idx = st.regs[4]
    k = _K_DEC
    hi_c = load_le(e.mem, src + (k << bv64(1)), 1)
    lo_c = load_le(e.mem, src + (k << bv64(1)) + bv64(1), 1)
    exp_b = z3.Concat(
        z3.Extract(3, 0, _hex_char_val(hi_c)),
        z3.Extract(3, 0, _hex_char_val(lo_c)),
    )
    return z3.And(
        (slen & bv64(1)) == bv64(0),
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == slen,
        st.regs[3] == out_len,
        st.regs[12] == bv64(-1),
        z3.ULE(idx, out_len),
        z3.Implies(
            z3.ULT(k, out_len),
            z3.And(
                load_le(st.mem, src + (k << bv64(1)), 1) == hi_c,
                load_le(st.mem, src + (k << bv64(1)) + bv64(1), 1) == lo_c,
            ),
        ),
        z3.Implies(
            z3.ULT(k, idx),
            z3.And(
                _is_hex_char(hi_c),
                _is_hex_char(lo_c),
                load_le(st.mem, dst + k, 1) == exp_b,
            ),
        ),
    )


def _post_hex_decode(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src, slen = e.regs[0], e.regs[1], e.regs[2]
    out_len = z3.LShR(slen, bv64(1))
    k = _K_DEC
    hi_c = load_le(e.mem, src + (k << bv64(1)), 1)
    lo_c = load_le(e.mem, src + (k << bv64(1)) + bv64(1), 1)
    exp_b = z3.Concat(
        z3.Extract(3, 0, _hex_char_val(hi_c)),
        z3.Extract(3, 0, _hex_char_val(lo_c)),
    )
    err_idx = r.regs[4]
    ok_case = z3.And(
        (slen & bv64(1)) == bv64(0),
        r.regs[0] == out_len,
        z3.Implies(
            z3.ULT(k, out_len),
            z3.And(
                _is_hex_char(hi_c),
                _is_hex_char(lo_c),
                load_le(r.mem, dst + k, 1) == exp_b,
            ),
        ),
    )
    err_case = z3.And(
        r.regs[0] == bv64(-1),
        z3.Or(
            (slen & bv64(1)) == bv64(1),
            z3.And(
                z3.ULT(err_idx, out_len),
                z3.Implies(
                    k == err_idx,
                    z3.Or(z3.Not(_is_hex_char(hi_c)), z3.Not(_is_hex_char(lo_c))),
                ),
            ),
        ),
    )
    return z3.Or(ok_case, err_case)


register_spec(ProofSpec(
    name="mako_hex_decode",
    setup=_setup_hex_decode,
    precond=_pre_hex_decode,
    loops=(
        LoopInvariant(
            label=".Lhex_dec_loop",
            invariant=_inv_hex_decode,
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 13),
            havoc_mem=True,
        ),
    ),
    postcond=_post_hex_decode,
))
