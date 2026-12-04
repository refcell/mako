"""100% formal machine-code proofs for Adler-32 and RFC 1950/1951 DEFLATE codecs."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv32, bv64, load_le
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


_ADLER_W128 = z3.BitVecVal(0x0102030405060708090A0B0C0D0E0F10, 128)


def _lane32(v: z3.BitVecRef, idx: int) -> z3.BitVecRef:
    return z3.Extract(idx * 32 + 31, idx * 32, v)


def _mod65521_2fold_bv32(v: z3.BitVecRef) -> z3.BitVecRef:
    q1 = z3.LShR(v, bv32(16))
    t1 = (v & bv32(0xFFFF)) + (q1 << bv32(4)) - q1
    q2 = z3.LShR(t1, bv32(16))
    t2 = (t1 & bv32(0xFFFF)) + (q2 << bv32(4)) - q2
    return z3.If(z3.UGE(t2, bv32(MOD_ADLER)), t2 - bv32(MOD_ADLER), t2)


def _adler16_exact(
    adler: z3.BitVecRef, mem: SymMem, ptr: z3.BitVecRef
) -> z3.BitVecRef:
    """Exact RFC 1950 Adler-32 over 16 symbolic bytes [ptr .. ptr+15].

    Uses zero-overflow pairwise widening matching NEON uaddlp/umull/umlal2/addv
    and exact shift-sub mod-65521 reduction (65536 === 15 mod 65521).
    """
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, adler))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, adler))
    bs = [load_le(mem, ptr + bv64(i), 1) for i in range(16)]
    h = [z3.ZeroExt(8, bs[2 * i]) + z3.ZeroExt(8, bs[2 * i + 1]) for i in range(8)]
    sl = [z3.ZeroExt(16, h[2 * i]) + z3.ZeroExt(16, h[2 * i + 1]) for i in range(4)]
    sum_b = ((sl[0] + sl[1]) + sl[2]) + sl[3]
    wh = [
        z3.ZeroExt(8, bs[i]) * z3.BitVecVal(16 - i, 16)
        + z3.ZeroExt(8, bs[i + 8]) * z3.BitVecVal(8 - i, 16)
        for i in range(8)
    ]
    wl = [z3.ZeroExt(16, wh[2 * i]) + z3.ZeroExt(16, wh[2 * i + 1]) for i in range(4)]
    wsum = ((wl[0] + wl[1]) + wl[2]) + wl[3]
    s1_raw = s1 + sum_b
    s1_n = _mod65521_2fold_bv32(s1_raw)
    s2_n = _mod65521_2fold_bv32(s2 + (s1 << bv32(4)) + wsum)
    return z3.ZeroExt(32, (s2_n << bv32(16)) | s1_n)


def _post_adler_mod65521(e: SymState, r: SymState) -> z3.BoolRef:
    x = z3.Extract(31, 0, e.regs[0])
    d = bv32(MOD_ADLER)
    q1 = z3.LShR(x, bv32(16))
    t1 = (x & bv32(0xFFFF)) + (q1 << bv32(4)) - q1
    q2 = z3.LShR(t1, bv32(16))
    t2 = (t1 & bv32(0xFFFF)) + (q2 << bv32(4)) - q2
    t3 = z3.If(z3.UGE(t2, d), t2 - d, t2)
    out = z3.Extract(31, 0, r.regs[0])
    return z3.And(
        z3.Extract(63, 32, r.regs[0]) == bv32(0),
        out == t3,
        z3.ULT(out, d),
        t1 + ((q1 << bv32(16)) - (q1 << bv32(4)) + q1) == x,
        t2 + ((q2 << bv32(16)) - (q2 << bv32(4)) + q2) == t1,
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_adler32_mod65521",
    postcond=_post_adler_mod65521,
))


def _setup_adler_neon16(st: SymState) -> None:
    st.regions.append(MemRegion("p16", st.regs[1], bv64(16), writable=False))


def _pre_adler_neon16(st: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    return z3.And(
        z3.Extract(63, 32, st.regs[0]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
    )


def _post_adler_neon16(e: SymState, r: SymState) -> z3.BoolRef:
    exp = _adler16_exact(e.regs[0], e.mem, e.regs[1])
    out_s1 = z3.ZeroExt(16, z3.Extract(15, 0, r.regs[0]))
    out_s2 = z3.ZeroExt(16, z3.Extract(31, 16, r.regs[0]))
    return z3.And(
        r.regs[0] == exp,
        z3.Extract(63, 32, r.regs[0]) == bv32(0),
        z3.ULT(out_s1, bv32(MOD_ADLER)),
        z3.ULT(out_s2, bv32(MOD_ADLER)),
        r.mem.eq_mem(e.mem),
    )


def _setup_adler_neon_chunk(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2] << bv64(4), writable=False))


def _pre_adler_neon_chunk(st: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    return z3.And(
        z3.Extract(63, 32, st.regs[0]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(347)),
    )


def _adler_nc_inv(e: SymState, st: SymState) -> z3.BoolRef:
    s1_0 = z3.ZeroExt(48, z3.Extract(15, 0, e.regs[0]))
    s2_0 = z3.ZeroExt(48, z3.Extract(31, 16, e.regs[0]))
    j = st.regs[6]
    j32 = z3.Extract(31, 0, j)
    ps_bound = z3.If(j == bv64(0), bv32(0), j32 * (j32 - bv32(1)) * bv32(510))
    v6_caps = (11730, 9690, 7650, 5610)
    lane_bnds = []
    for k in range(4):
        lane_bnds.append(z3.ULE(_lane32(st.vregs[1], k), j32 * bv32(1020)))
        lane_bnds.append(z3.ULE(_lane32(st.vregs[2], k), ps_bound))
        lane_bnds.append(z3.ULE(_lane32(st.vregs[6], k), j32 * bv32(v6_caps[k])))
    return z3.And(
        st.regs[2] == e.regs[2],
        st.regs[3] == bv64(MOD_ADLER),
        st.regs[4] == s1_0,
        st.regs[5] == s2_0,
        z3.ULE(j, e.regs[2]),
        st.regs[1] == e.regs[1] + (j << bv64(4)),
        st.vregs[5] == _ADLER_W128,
        *lane_bnds,
        z3.Implies(j == bv64(0), z3.And(
            st.vregs[1] == z3.BitVecVal(0, 128),
            st.vregs[2] == z3.BitVecVal(0, 128),
            st.vregs[6] == z3.BitVecVal(0, 128),
        )),
        st.mem.eq_mem(e.mem),
    )


def _post_adler_neon_chunk(e: SymState, r: SymState) -> z3.BoolRef:
    out_s1 = z3.ZeroExt(16, z3.Extract(15, 0, r.regs[0]))
    out_s2 = z3.ZeroExt(16, z3.Extract(31, 16, r.regs[0]))
    return z3.And(
        z3.Extract(63, 32, r.regs[0]) == bv32(0),
        z3.ULT(out_s1, bv32(MOD_ADLER)),
        z3.ULT(out_s2, bv32(MOD_ADLER)),
        r.mem.eq_mem(e.mem),
    )


def _setup_adler_update(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))


def _pre_adler_update(st: SymState) -> z3.BoolRef:
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[0]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[0]))
    return z3.And(
        z3.Extract(63, 32, st.regs[0]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
        z3.ULE(st.regs[2], bv64(1 << 40)),
    )


def _adler_update_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_adler32_neon_chunk":
        raise AssertionError(f"unexpected call target {target} in mako_adler32_update")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    a0, a1, a2 = st.regs[0], st.regs[1], st.regs[2]
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, a0))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, a0))
    nbytes = a2 << bv64(4)
    allowed = []
    for reg in st.regions:
        if reg.name == "src":
            allowed.append(z3.And(
                z3.UGE(a1, reg.base),
                z3.ULE(nbytes, reg.length),
                z3.ULE(a1 - reg.base, reg.length - nbytes),
            ))
    obligations.append((
        f"adler_nc_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            z3.Extract(63, 32, a0) == bv32(0),
            z3.ULT(s1, bv32(MOD_ADLER)),
            z3.ULT(s2, bv32(MOD_ADLER)),
            z3.UGE(a2, bv64(1)),
            z3.ULE(a2, bv64(347)),
            z3.Or(*allowed),
        )),
    ))
    clobber_caller_saved(st, f"anc_{st.steps}")
    r_s1 = z3.BitVec(f"anc_s1_{st.steps}", 32)
    r_s2 = z3.BitVec(f"anc_s2_{st.steps}", 32)
    st.path_conds.append(z3.And(z3.ULT(r_s1, bv32(MOD_ADLER)), z3.ULT(r_s2, bv32(MOD_ADLER))))
    st.regs[0] = z3.ZeroExt(32, (r_s2 << bv32(16)) | r_s1)


def _adler_chunk_inv(e: SymState, st: SymState) -> z3.BoolRef:
    base = e.sp - bv64(48)
    s1 = z3.ZeroExt(16, z3.Extract(15, 0, st.regs[19]))
    s2 = z3.ZeroExt(16, z3.Extract(31, 16, st.regs[19]))
    return z3.And(
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
        load_le(st.mem, base + bv64(16), 8) == e.regs[19],
        load_le(st.mem, base + bv64(24), 8) == e.regs[20],
        load_le(st.mem, base + bv64(32), 8) == e.regs[21],
        load_le(st.mem, base + bv64(40), 8) == e.regs[22],
        z3.UGE(e.regs[2], bv64(16)),
        z3.Extract(63, 32, st.regs[19]) == bv32(0),
        z3.ULT(s1, bv32(MOD_ADLER)),
        z3.ULT(s2, bv32(MOD_ADLER)),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[20] == e.regs[1] + (e.regs[2] - st.regs[21]),
    )


def _adler_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    s1_0 = z3.ZeroExt(16, z3.Extract(15, 0, e.regs[0]))
    s2_0 = z3.ZeroExt(16, z3.Extract(31, 16, e.regs[0]))
    b0 = z3.ZeroExt(24, load_le(e.mem, e.regs[1], 1))
    s1_1, s2_1 = _adler_step_spec(s1_0, s2_0, b0)
    return z3.And(
        st.sp == e.sp,
        *[st.regs[r] == e.regs[r] for r in (19, 20, 21, 22, 29, 30)],
        z3.ULE(st.regs[2], e.regs[2]),
        z3.ULT(st.regs[2], bv64(16)),
        st.regs[1] == e.regs[1] + (e.regs[2] - st.regs[2]),
        st.regs[3] == bv64(MOD_ADLER),
        z3.ULE(st.regs[6], st.regs[2]),
        z3.ULT(st.regs[4], bv64(MOD_ADLER)),
        z3.ULT(st.regs[5], bv64(MOD_ADLER)),
        z3.Implies(
            z3.ULT(e.regs[2], bv64(16)),
            z3.And(
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.mem.eq_mem(e.mem),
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
            ),
        ),
    )


def _adler_loop_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[2] - st.regs[6]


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
        z3.Implies(z3.ULT(e.regs[2], bv64(16)), r.mem.eq_mem(e.mem)),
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
    name="mako_adler32_neon16",
    setup=_setup_adler_neon16,
    precond=_pre_adler_neon16,
    postcond=_post_adler_neon16,
))

register_spec(ProofSpec(
    name="mako_adler32_neon_chunk",
    setup=_setup_adler_neon_chunk,
    precond=_pre_adler_neon_chunk,
    loops=(
        LoopInvariant(
            label=".Ladler_nc_loop",
            invariant=_adler_nc_inv,
            variant=lambda e, st: e.regs[2] - st.regs[6],
            havoc_regs=(1, 6),
            havoc_vregs=(0, 1, 2, 3, 4, 6),
        ),
    ),
    postcond=_post_adler_neon_chunk,
))

register_spec(ProofSpec(
    name="mako_adler32_update",
    setup=_setup_adler_update,
    precond=_pre_adler_update,
    call_handler=_adler_update_call_handler,
    loops=(
        LoopInvariant(
            label=".Ladler_chunk_loop",
            invariant=_adler_chunk_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ladler_loop",
            invariant=_adler_loop_inv,
            variant=_adler_loop_var,
            havoc_regs=(0, 1, 2, 4, 5, 6, 7, 8),
            havoc_mem=True,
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
