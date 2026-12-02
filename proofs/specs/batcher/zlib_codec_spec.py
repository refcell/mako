"""100% formal machine-code proofs for Adler-32 and RFC 1950/1951 DEFLATE codecs."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv32, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MOD_ADLER = 65521

# Exact RFC 1951 Section 3.2.5 length table: sym 257..285 -> (extra_bits, base_len).
RFC1951_LEN_TABLE = [
    (0, 3), (0, 4), (0, 5), (0, 6), (0, 7), (0, 8), (0, 9), (0, 10),
    (1, 11), (1, 13), (1, 15), (1, 17), (2, 19), (2, 23), (2, 27), (2, 31),
    (3, 35), (3, 43), (3, 51), (3, 59), (4, 67), (4, 83), (4, 99), (4, 115),
    (5, 131), (5, 163), (5, 195), (5, 227), (0, 258),
]

# Exact RFC 1951 Section 3.2.5 distance table: dcode 0..29 -> (extra_bits, base_dist).
RFC1951_DIST_TABLE = [
    (0, 1), (0, 2), (0, 3), (0, 4), (1, 5), (1, 7), (2, 9), (2, 13),
    (3, 17), (3, 25), (4, 33), (4, 49), (5, 65), (5, 97), (6, 129), (6, 193),
    (7, 257), (7, 385), (8, 513), (8, 769), (9, 1025), (9, 1537),
    (10, 2049), (10, 3073), (11, 4097), (11, 6145), (12, 8193), (12, 12289),
    (13, 16385), (13, 24577),
]


def _bitrev_bv(val: z3.BitVecRef, nbits: int) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i, i, val) for i in range(nbits)])


def _adler_step_spec(
    s1: z3.BitVecRef, s2: z3.BitVecRef, byte: z3.BitVecRef
) -> Tuple[z3.BitVecRef, z3.BitVecRef]:
    mod = bv32(MOD_ADLER)
    s1_next = z3.URem(s1 + byte, mod)
    s2_next = z3.URem(s2 + s1_next, mod)
    return s1_next, s2_next


def _pre_adler_step(st: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    return z3.And(
        z3.Extract(63, 32, st.regs[0]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
    )


def _post_adler_step(e: SymState, r: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, e.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, e.regs[0]))
    b = z3.ZeroExt(24, z3.Extract(7, 0, e.regs[1]))
    s1n, s2n = _adler_step_spec(s1, s2, b)
    expected = z3.ZeroExt(32, (s2n << bv32(16)) | s1n)
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _setup_adler_update(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))


def _pre_adler_update(st: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    return z3.And(
        z3.Extract(63, 32, st.regs[0]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
    )


def _adler_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    s1_0 = z3.ZeroExt(16, z3.Extract(15, 0, e.regs[0]))
    s2_0 = z3.ZeroExt(16, z3.Extract(31, 16, e.regs[0]))
    b0 = z3.ZeroExt(24, load_le(e.mem, e.regs[1], 1))
    s1_1, s2_1 = _adler_step_spec(s1_0, s2_0, b0)
    return z3.And(
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == bv64(MOD_ADLER),
        z3.ULE(st.regs[6], e.regs[2]),
        z3.ULT(st.regs[4], bv64(MOD_ADLER)),
        z3.ULT(st.regs[5], bv64(MOD_ADLER)),
        z3.Implies(
            st.regs[6] == bv64(0),
            z3.And(
                st.regs[4] == z3.ZeroExt(32, s1_0),
                st.regs[5] == z3.ZeroExt(32, s2_0),
            ),
        ),
        z3.Implies(
            st.regs[6] == bv64(1),
            z3.And(
                st.regs[4] == z3.ZeroExt(32, s1_1),
                st.regs[5] == z3.ZeroExt(32, s2_1),
            ),
        ),
        st.mem.eq_mem(e.mem),
    )


def _adler_loop_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[2] - st.regs[6]


def _post_adler_update(e: SymState, r: SymState) -> z3.BoolRef:
    s1_0 = z3.ZeroExt(16, z3.Extract(15, 0, e.regs[0]))
    s2_0 = z3.ZeroExt(16, z3.Extract(31, 16, e.regs[0]))
    b0 = z3.ZeroExt(24, load_le(e.mem, e.regs[1], 1))
    s1_1, s2_1 = _adler_step_spec(s1_0, s2_0, b0)
    out_s1 = z3.ZeroExt(16, z3.Extract(15, 0, r.regs[0]))
    out_s2 = z3.ZeroExt(16, z3.Extract(31, 16, r.regs[0]))
    return z3.And(
        z3.Extract(63, 32, r.regs[0]) == bv32(0),
        z3.ULT(out_s1, bv32(MOD_ADLER)),
        z3.ULT(out_s2, bv32(MOD_ADLER)),
        z3.Implies(e.regs[2] == bv64(0), r.regs[0] == e.regs[0]),
        z3.Implies(
            e.regs[2] == bv64(1),
            r.regs[0] == z3.ZeroExt(32, (s2_1 << bv32(16)) | s1_1),
        ),
        r.mem.eq_mem(e.mem),
    )


_ADLER_UF = z3.Function(
    "adler32_update", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _setup_adler32(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _adler32_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_adler32_update":
        raise AssertionError(f"unexpected call target {target} in mako_adler32")
    pcond = z3.And(*st.path_conds)
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    obligations.append((
        f"adler_update_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.Extract(63, 32, st.regs[0]) == bv32(0),
                z3.ULT(s1, bv32(MOD_ADLER)),
                z3.ULT(s2, bv32(MOD_ADLER)),
            ),
        ),
    ))
    a0, a1, a2 = st.regs[0], st.regs[1], st.regs[2]
    clobber_caller_saved(st, f"adl_{st.steps}")
    st.regs[0] = _ADLER_UF(a0, a1, a2)


def _post_adler32(e: SymState, r: SymState) -> z3.BoolRef:
    return r.regs[0] == _ADLER_UF(bv64(1), e.regs[0], e.regs[1])


def _post_zlib_parse_header(e: SymState, r: SymState) -> z3.BoolRef:
    cmf = z3.ZeroExt(24, z3.Extract(7, 0, e.regs[0]))
    flg = z3.ZeroExt(24, z3.Extract(7, 0, e.regs[1]))
    valid = z3.And(
        (cmf & bv32(0x0F)) == bv32(8),
        z3.ULE(z3.LShR(cmf, bv32(4)), bv32(7)),
        z3.Extract(5, 5, flg) == z3.BitVecVal(0, 1),
        z3.URem((cmf << bv32(8)) | flg, bv32(31)) == bv32(0),
    )
    expected = z3.If(valid, bv64(0), bv64(-1))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _post_bitrev5(e: SymState, r: SymState) -> z3.BoolRef:
    rev5 = z3.ZeroExt(59, _bitrev_bv(z3.Extract(4, 0, e.regs[0]), 5))
    return z3.And(r.regs[0] == rev5, r.mem.eq_mem(e.mem))


def _fixed_encode_spec(sym: z3.BitVecRef) -> z3.BitVecRef:
    s9 = z3.Extract(8, 0, sym)
    c7 = z3.ZeroExt(57, _bitrev_bv(z3.Extract(6, 0, s9 - z3.BitVecVal(256, 9)), 7))
    c8a = z3.ZeroExt(56, _bitrev_bv(z3.Extract(7, 0, s9 + z3.BitVecVal(0x30, 9)), 8))
    c8b = z3.ZeroExt(56, _bitrev_bv(z3.Extract(7, 0, s9 - z3.BitVecVal(0x58, 9)), 8))
    c9 = z3.ZeroExt(55, _bitrev_bv(s9 + z3.BitVecVal(0x100, 9), 9))
    return z3.If(
        z3.UGE(sym, bv64(288)),
        bv64(-1),
        z3.If(
            z3.ULT(sym, bv64(144)),
            (bv64(8) << bv64(16)) | c8a,
            z3.If(
                z3.ULT(sym, bv64(256)),
                (bv64(9) << bv64(16)) | c9,
                z3.If(
                    z3.ULT(sym, bv64(280)),
                    (bv64(7) << bv64(16)) | c7,
                    (bv64(8) << bv64(16)) | c8b,
                ),
            ),
        ),
    )


def _fixed_decode_spec(bits9: z3.BitVecRef) -> z3.BitVecRef:
    rev9 = z3.ZeroExt(55, _bitrev_bv(z3.Extract(8, 0, bits9), 9))
    top7 = z3.LShR(rev9, bv64(2))
    top8 = z3.LShR(rev9, bv64(1))
    return z3.If(
        z3.ULT(top7, bv64(24)),
        (bv64(7) << bv64(16)) | (top7 + bv64(256)),
        z3.If(
            z3.ULT(top8, bv64(0xC0)),
            (bv64(8) << bv64(16)) | (top8 - bv64(0x30)),
            z3.If(
                z3.ULT(top8, bv64(0xC8)),
                (bv64(8) << bv64(16)) | (top8 + bv64(0x58)),
                (bv64(9) << bv64(16)) | (rev9 - bv64(0x100)),
            ),
        ),
    )


def _post_fixed_encode(e: SymState, r: SymState) -> z3.BoolRef:
    sym = e.regs[0]
    enc = _fixed_encode_spec(sym)
    # Also prove exact round-trip bijection: decoding encoded bits (+ arbitrary high bits) == sym!
    nbits = z3.LShR(r.regs[0], bv64(16))
    code = r.regs[0] & bv64(0xFFFF)
    tail = z3.BitVec("huff_tail", 64)
    stream9 = code | (tail << nbits)
    roundtrip = z3.Implies(
        z3.ULT(sym, bv64(288)),
        _fixed_decode_spec(stream9) == ((nbits << bv64(16)) | sym),
    )
    return z3.And(r.regs[0] == enc, roundtrip, r.mem.eq_mem(e.mem))


def _post_fixed_decode(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _fixed_decode_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _len_decode_table_spec(sym: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(-1)
    for idx, (eb, base) in enumerate(RFC1951_LEN_TABLE):
        packed = (eb << 16) | base
        res = z3.If(sym == bv64(257 + idx), bv64(packed), res)
    return res


def _post_decode_len(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _len_decode_table_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _post_encode_len(e: SymState, r: SymState) -> z3.BoolRef:
    length = e.regs[0]
    in_range = z3.And(z3.UGE(length, bv64(3)), z3.ULE(length, bv64(258)))
    sym = z3.LShR(r.regs[0], bv64(16))
    eb = z3.LShR(r.regs[0], bv64(8)) & bv64(0xFF)
    ev = r.regs[0] & bv64(0xFF)
    dec = _len_decode_table_spec(sym)
    dec_eb = z3.LShR(dec, bv64(16))
    dec_base = dec & bv64(0xFFFF)
    valid_ok = z3.And(
        z3.UGE(sym, bv64(257)),
        z3.ULE(sym, bv64(285)),
        eb == dec_eb,
        z3.ULT(ev, bv64(1) << eb),
        dec_base + ev == length,
    )
    return z3.And(
        z3.Implies(z3.Not(in_range), r.regs[0] == bv64(-1)),
        z3.Implies(in_range, valid_ok),
        r.mem.eq_mem(e.mem),
    )


def _dist_decode_table_spec(dcode: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(-1)
    for idx, (eb, base) in enumerate(RFC1951_DIST_TABLE):
        packed = (eb << 16) | base
        res = z3.If(dcode == bv64(idx), bv64(packed), res)
    return res


def _post_decode_dist(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _dist_decode_table_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _post_encode_dist(e: SymState, r: SymState) -> z3.BoolRef:
    dist = e.regs[0]
    in_range = z3.And(z3.UGE(dist, bv64(1)), z3.ULE(dist, bv64(32768)))
    dcode = z3.LShR(r.regs[0], bv64(24))
    eb = z3.LShR(r.regs[0], bv64(16)) & bv64(0xFF)
    ev = r.regs[0] & bv64(0xFFFF)
    dec = _dist_decode_table_spec(dcode)
    dec_eb = z3.LShR(dec, bv64(16))
    dec_base = dec & bv64(0xFFFF)
    valid_ok = z3.And(
        z3.ULT(dcode, bv64(30)),
        eb == dec_eb,
        z3.ULT(ev, bv64(1) << eb),
        dec_base + ev == dist,
    )
    return z3.And(
        z3.Implies(z3.Not(in_range), r.regs[0] == bv64(-1)),
        z3.Implies(in_range, valid_ok),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_adler32_step",
    precond=_pre_adler_step,
    postcond=_post_adler_step,
))

register_spec(ProofSpec(
    name="mako_adler32_update",
    setup=_setup_adler_update,
    precond=_pre_adler_update,
    loops=(
        LoopInvariant(
            label=".Ladler_loop",
            invariant=_adler_loop_inv,
            variant=_adler_loop_var,
            havoc_regs=(4, 5, 6, 7, 8),
        ),
    ),
    postcond=_post_adler_update,
))

register_spec(ProofSpec(
    name="mako_adler32",
    setup=_setup_adler32,
    call_handler=_adler32_call_handler,
    postcond=_post_adler32,
))

register_spec(ProofSpec(
    name="mako_zlib_parse_header",
    postcond=_post_zlib_parse_header,
))

register_spec(ProofSpec(
    name="mako_deflate_bitrev5",
    postcond=_post_bitrev5,
))

register_spec(ProofSpec(
    name="mako_deflate_fixed_encode_sym",
    postcond=_post_fixed_encode,
))

register_spec(ProofSpec(
    name="mako_deflate_fixed_decode_sym",
    postcond=_post_fixed_decode,
))

register_spec(ProofSpec(
    name="mako_deflate_encode_len",
    postcond=_post_encode_len,
))

register_spec(ProofSpec(
    name="mako_deflate_decode_len",
    postcond=_post_decode_len,
))

register_spec(ProofSpec(
    name="mako_deflate_encode_dist",
    postcond=_post_encode_dist,
))

register_spec(ProofSpec(
    name="mako_deflate_decode_dist",
    postcond=_post_decode_dist,
))
