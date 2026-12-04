"""Formal Z3 specifications for src/utilities/http/gzip.S (16 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_UNDERFLOW = (1 << 64) - 3
_ERR_BOUNDS = (1 << 64) - 4
_ERR_FULL = (1 << 64) - 14
_ERR_CRYPTO = (1 << 64) - 15

_GZIP_BASE_HDR = 10
_GZIP_TRAILER = 8
_GZIP_MIN_FRAME = 18
_GZIP_MAX_LEN = 16777216
_GZIP_H_SIZE = 48
_ZLIB_MIN_FRAME = 6
_ZLIB_I_SIZE = 48
_ENC_MAX_HDR = 1024

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000


def _call_stub(st, target, obs):
    if target in (
        "mako_gzip_crc32_byte",
        "mako_gzip_crc32_update",
        "mako_gzip_crc32",
        "mako_adler32",
    ):
        clobber_caller_saved(st, f"gcrc_{len(obs)}")
        r = z3.BitVec(f"gcrc_r_{len(obs)}", 64)
        st.path_conds.append(z3.ULE(r, bv64(0xFFFFFFFF)))
        st.regs[0] = r
        return True
    if target == "mako_gzip_skip_cstr":
        pos, end = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"gsc_{len(obs)}")
        r = z3.BitVec(f"gsc_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.UGT(r, pos), z3.ULE(r, end)),
                r == bv64(_ERR_UNDERFLOW),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_gzip_parse_hdr_opt":
        slen, pos, pout = st.regs[1], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"gho_{len(obs)}")
        r = z3.BitVec(f"gho_r_{len(obs)}", 64)
        np = z3.BitVec(f"gho_p_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(r == bv64(_OK), z3.UGE(np, pos), z3.ULE(np, slen)),
                r == bv64(_ERR_UNDERFLOW),
                r == bv64(_ERR_CRYPTO),
            )
        )
        st.mem = store_le(st.mem, pout, np, 8)
        st.regs[0] = r
        return True
    if target == "mako_gzip_parse_hdr":
        slen, hout = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"gph_{len(obs)}")
        r = z3.BitVec(f"gph_r_{len(obs)}", 64)
        hlen = z3.BitVec(f"gph_hl_{len(obs)}", 64)
        plen = z3.BitVec(f"gph_pl_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.UGE(hlen, bv64(_GZIP_BASE_HDR)),
                    z3.ULE(hlen, slen - bv64(_GZIP_TRAILER)),
                    plen == slen - bv64(_GZIP_TRAILER) - hlen,
                ),
                r == bv64(_ERR_UNDERFLOW),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_CRYPTO),
            )
        )
        st.mem = store_le(st.mem, hout + bv64(32), hlen, 8)
        st.mem = store_le(st.mem, hout + bv64(40), plen, 8)
        st.regs[0] = r
        return True
    if target == "mako_gzip_write_hdr":
        cap = st.regs[1]
        clobber_caller_saved(st, f"gwh_{len(obs)}")
        r = z3.BitVec(f"gwh_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGE(cap, bv64(_GZIP_BASE_HDR)),
                r == bv64(_GZIP_BASE_HDR),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_gzip_write_trailer":
        cap = st.regs[1]
        clobber_caller_saved(st, f"gwt_{len(obs)}")
        r = z3.BitVec(f"gwt_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGE(cap, bv64(_GZIP_TRAILER)),
                r == bv64(_GZIP_TRAILER),
                r == bv64(_ERR_BOUNDS),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_gzip_read_trailer":
        slen, cp, ip = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"grt_{len(obs)}")
        r = z3.BitVec(f"grt_r_{len(obs)}", 64)
        crc = z3.BitVec(f"grt_c_{len(obs)}", 64)
        isz = z3.BitVec(f"grt_i_{len(obs)}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGE(slen, bv64(_GZIP_TRAILER)),
                z3.And(
                    r == bv64(_OK),
                    z3.ULE(crc, bv64(0xFFFFFFFF)),
                    z3.ULE(isz, bv64(0xFFFFFFFF)),
                ),
                r == bv64(_ERR_UNDERFLOW),
            )
        )
        st.mem = store_le(st.mem, cp, crc, 8)
        st.mem = store_le(st.mem, ip, isz, 8)
        st.regs[0] = r
        return True
    if target in ("mako_deflate_fixed_encode", "mako_deflate_stored_encode"):
        dcap = st.regs[3]
        clobber_caller_saved(st, f"dfe_{len(obs)}")
        r = z3.BitVec(f"dfe_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.ULE(r, dcap),
                r == bv64(_ERR_FULL),
                r == bv64(_ERR_BOUNDS),
                r == bv64(_ERR_INVALID),
            )
        )
        st.regs[0] = r
        return True
    if target == "mako_deflate_decode":
        slen, dcap, cout = st.regs[1], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"dfd_{len(obs)}")
        r = z3.BitVec(f"dfd_r_{len(obs)}", 64)
        cons = z3.BitVec(f"dfd_c_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(z3.ULE(r, dcap), z3.ULE(cons, slen)),
                r == bv64(_ERR_INVALID),
                r == bv64(_ERR_BOUNDS),
                r == bv64(_ERR_FULL),
                r == bv64(_ERR_UNDERFLOW),
            )
        )
        st.mem = store_le(st.mem, cout, cons, 8)
        st.regs[0] = r
        return True
    if target == "mako_zlib_parse_header":
        clobber_caller_saved(st, f"zph_{len(obs)}")
        r = z3.BitVec(f"zph_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_INVALID)))
        st.regs[0] = r
        return True
    if target == "mako_http_pool_tok_eq_ci":
        clobber_caller_saved(st, f"teq_{len(obs)}")
        r = z3.BitVec(f"teq_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_http_pool_next_tok":
        slen, pos, sp, ep = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"ntk_{len(obs)}")
        r = z3.BitVec(f"ntk_r_{len(obs)}", 64)
        sv = z3.BitVec(f"ntk_s_{len(obs)}", 64)
        ev = z3.BitVec(f"ntk_e_{len(obs)}", 64)
        st.path_conds.append(
            z3.And(
                z3.UGE(r, pos),
                z3.ULE(r, slen),
                z3.UGE(sv, pos),
                z3.ULE(sv, ev),
                z3.ULE(ev, r),
            )
        )
        st.mem = store_le(st.mem, sp, sv, 8)
        st.mem = store_le(st.mem, ep, ev, 8)
        st.regs[0] = r
        return True
    if target == "mako_gzip_split_coding":
        s, e, qp = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"gsc2_{len(obs)}")
        r = z3.BitVec(f"gsc2_r_{len(obs)}", 64)
        qz = z3.BitVec(f"gsc2_q_{len(obs)}", 64)
        st.path_conds.append(
            z3.And(z3.UGE(r, s), z3.ULE(r, e), z3.Or(qz == bv64(0), qz == bv64(1)))
        )
        st.mem = store_le(st.mem, qp, qz, 8)
        st.regs[0] = r
        return True
    return False


# 1. mako_gzip_crc32_byte
register_spec(
    ProofSpec(
        name="mako_gzip_crc32_byte",
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        loops=(
            LoopInvariant(
                label=".Lgcrcb_loop",
                invariant=lambda e, st: z3.And(
                    z3.ULE(st.regs[0], bv64(0xFFFFFFFF)),
                    st.regs[2] == bv64(0xEDB88320),
                    z3.ULE(st.regs[3], bv64(8)),
                ),
                variant=lambda e, st: bv64(8) - st.regs[3],
            ),
        ),
    )
)


# 2. mako_gzip_crc32_update
register_spec(
    ProofSpec(
        name="mako_gzip_crc32_update",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[2], False)),
        precond=lambda st: z3.And(st.regs[1] == bv64(_B0), z3.ULE(st.regs[2], bv64(_GZIP_MAX_LEN))),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        loops=(
            LoopInvariant(
                label=".Lgcrcu_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    z3.ULE(st.regs[19], bv64(0xFFFFFFFF)),
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[2]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                ),
                variant=lambda e, st: e.regs[2] - st.regs[22],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 3. mako_gzip_crc32
register_spec(
    ProofSpec(
        name="mako_gzip_crc32",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN))),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
        call_handler=_call_stub,
    )
)


# 4. mako_gzip_skip_cstr
register_spec(
    ProofSpec(
        name="mako_gzip_skip_cstr",
        setup=lambda st: st.regions.append(MemRegion("buf", bv64(_B0), st.regs[2], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGT(r.regs[0], e.regs[1]), z3.ULE(r.regs[0], e.regs[2])),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
        ),
        loops=(
            LoopInvariant(
                label=".Lgsc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.UGE(st.regs[3], e.regs[1]),
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            ),
        ),
    )
)


# 5. mako_gzip_parse_hdr_opt
register_spec(
    ProofSpec(
        name="mako_gzip_parse_hdr_opt",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("pout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[4] == bv64(_B1),
            z3.ULE(st.regs[3], st.regs[1]),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_CRYPTO),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[4], 8), e.regs[3]),
                    z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 6. mako_gzip_parse_hdr
register_spec(
    ProofSpec(
        name="mako_gzip_parse_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("out", bv64(_B1), bv64(_GZIP_H_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_CRYPTO),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[2] + bv64(32), 8), bv64(_GZIP_BASE_HDR)),
                    load_le(r.mem, e.regs[2] + bv64(32), 8)
                    + load_le(r.mem, e.regs[2] + bv64(40), 8)
                    + bv64(_GZIP_TRAILER)
                    == e.regs[1],
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 7. mako_gzip_write_hdr
register_spec(
    ProofSpec(
        name="mako_gzip_write_hdr",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[1], True)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(4096))),
        postcond=lambda e, r: z3.If(
            z3.UGE(e.regs[1], bv64(_GZIP_BASE_HDR)),
            z3.And(
                r.regs[0] == bv64(_GZIP_BASE_HDR),
                load_le(r.mem, e.regs[0], 1) == z3.BitVecVal(0x1F, 8),
                load_le(r.mem, e.regs[0] + bv64(1), 1) == z3.BitVecVal(0x8B, 8),
                load_le(r.mem, e.regs[0] + bv64(2), 1) == z3.BitVecVal(8, 8),
            ),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
    )
)


# 8. mako_gzip_write_trailer
register_spec(
    ProofSpec(
        name="mako_gzip_write_trailer",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[1], True)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(4096))),
        postcond=lambda e, r: z3.If(
            z3.UGE(e.regs[1], bv64(_GZIP_TRAILER)),
            z3.And(
                r.regs[0] == bv64(_GZIP_TRAILER),
                load_le(r.mem, e.regs[0], 4) == z3.Extract(31, 0, e.regs[2]),
                load_le(r.mem, e.regs[0] + bv64(4), 4) == z3.Extract(31, 0, e.regs[3]),
            ),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
    )
)


# 9. mako_gzip_read_trailer
register_spec(
    ProofSpec(
        name="mako_gzip_read_trailer",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("cout", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("iout", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.If(
            z3.UGE(e.regs[1], bv64(_GZIP_TRAILER)),
            z3.And(
                r.regs[0] == bv64(_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(0xFFFFFFFF)),
                z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(0xFFFFFFFF)),
            ),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
        ),
    )
)


# 10. mako_gzip_compress
register_spec(
    ProofSpec(
        name="mako_gzip_compress",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("dst", bv64(_B1), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN + 16)),
            z3.ULE(st.regs[3], bv64(_GZIP_MAX_LEN + 64)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(_GZIP_MIN_FRAME)), z3.ULE(r.regs[0], e.regs[3])),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_FULL),
        ),
        call_handler=_call_stub,
    )
)


# 11. mako_gzip_decompress
register_spec(
    ProofSpec(
        name="mako_gzip_decompress",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("dst", bv64(_B1), st.regs[3], True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN + 16)),
            z3.ULE(st.regs[3], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], e.regs[3]),
            r.regs[0] == bv64(_ERR_UNDERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_FULL),
            r.regs[0] == bv64(_ERR_CRYPTO),
        ),
        call_handler=_call_stub,
    )
)


# 12. mako_gzip_zlib_inspect
register_spec(
    ProofSpec(
        name="mako_gzip_zlib_inspect",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("out", bv64(_B1), bv64(_ZLIB_I_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_UNDERFLOW),
                r.regs[0] == bv64(_ERR_INVALID),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    load_le(r.mem, e.regs[2] + bv64(16), 8) == bv64(2),
                    load_le(r.mem, e.regs[2] + bv64(24), 8) == e.regs[1] - bv64(_ZLIB_MIN_FRAME),
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 13. mako_gzip_zlib_verify_adler
register_spec(
    ProofSpec(
        name="mako_gzip_zlib_verify_adler",
        setup=lambda st: st.regions.append(MemRegion("plain", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_GZIP_MAX_LEN))),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=_call_stub,
    )
)


# 14. mako_gzip_parse_content_enc
register_spec(
    ProofSpec(
        name="mako_gzip_parse_content_enc",
        setup=lambda st: st.regions.append(MemRegion("val", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_ENC_MAX_HDR + 16))
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(3)),
        call_handler=_call_stub,
    )
)


# 15. mako_gzip_split_coding
register_spec(
    ProofSpec(
        name="mako_gzip_split_coding",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_B0), st.regs[2], False)),
            st.regions.append(MemRegion("qout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[3] == bv64(_B1),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_ENC_MAX_HDR)),
        ),
        postcond=lambda e, r: z3.And(
            z3.UGE(r.regs[0], e.regs[1]),
            z3.ULE(r.regs[0], e.regs[2]),
            z3.Or(
                load_le(r.mem, e.regs[3], 8) == bv64(0),
                load_le(r.mem, e.regs[3], 8) == bv64(1),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lgsc2_semi",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.UGE(st.regs[4], e.regs[1]),
                    z3.ULE(st.regs[4], e.regs[2]),
                    st.regs[5] == e.regs[2],
                    st.regs[6] == bv64(0),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lgsc2_ws1",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.UGE(st.regs[4], e.regs[1]),
                    z3.ULE(st.regs[4], e.regs[2]),
                    z3.UGE(st.regs[5], e.regs[1]),
                    z3.ULE(st.regs[5], e.regs[2]),
                    st.regs[6] == bv64(0),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lgsc2_qfrac",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.UGE(st.regs[4], e.regs[1]),
                    z3.ULE(st.regs[4], e.regs[2]),
                    z3.UGE(st.regs[5], e.regs[1]),
                    z3.ULE(st.regs[5], e.regs[2]),
                    z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(1)),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lgsc2_trim",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.UGE(st.regs[5], e.regs[1]),
                    z3.ULE(st.regs[5], e.regs[2]),
                    z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(1)),
                ),
                variant=lambda e, st: st.regs[5] - e.regs[1],
            ),
        ),
    )
)


# 16. mako_gzip_accepts_gzip
register_spec(
    ProofSpec(
        name="mako_gzip_accepts_gzip",
        setup=lambda st: st.regions.append(MemRegion("val", bv64(_B0), st.regs[1], False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_ENC_MAX_HDR + 16))
        ),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        loops=(
            LoopInvariant(
                label=".Lgag_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    z3.ULE(e.regs[1], bv64(_ENC_MAX_HDR)),
                    z3.ULE(st.regs[21], e.regs[1]),
                    z3.Or(st.regs[22] == bv64(0), st.regs[22] == bv64(1)),
                    z3.Or(st.regs[23] == bv64(0), st.regs[23] == bv64(1)),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[21],
            ),
        ),
        call_handler=_call_stub,
    )
)
