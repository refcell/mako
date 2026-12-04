"""Formal verification specs for src/batcher/compress/brotli_lut.S.

Proves bit-exact mathematical equivalence against RFC 7932 for all 9 lookup and
codec bijection functions: §7.1 Lut0/Lut1/Lut2 and 4-mode literal context ID,
§6 26-entry block-length code table, §4 distance (1..65532), insert-length
(0..32768), and copy-length (2..65536) encoders (including inverse-decode
round-trip identities), and §5 704-symbol IC matrix encoder.
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import SymState, bv64
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_ERR_INVALID = bv64(-1 & ((1 << 64) - 1))

_LUT0_LO = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
]

_BLEN_BASE = [
    1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209,
    241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625,
]
_BLEN_EB = [
    2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
    6, 6, 7, 8, 9, 10, 11, 12, 13, 24,
]

_ILEN_BUCKETS = [
    (0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0),
    (6, 1), (8, 1), (10, 2), (14, 2), (18, 3), (26, 3),
    (34, 4), (50, 4), (66, 5), (98, 5), (130, 6), (194, 7),
    (322, 8), (578, 9), (1090, 10), (2114, 12), (6210, 14), (22594, 24),
]

_CLEN_BUCKETS = [
    (2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0),
    (10, 1), (12, 1), (14, 2), (18, 2), (22, 3), (30, 3), (38, 4), (54, 4),
    (70, 5), (102, 5), (134, 6), (198, 7), (326, 8), (582, 9), (1094, 10), (2118, 24),
]


def _lut0_expr(x: z3.BitVecRef) -> z3.BitVecRef:
    b = x & bv64(0xFF)
    hi = ((z3.LShR(b, bv64(5)) & bv64(2)) | (b & bv64(1)))
    exp = hi
    for k in range(127, -1, -1):
        exp = z3.If(b == bv64(k), bv64(_LUT0_LO[k]), exp)
    return exp


def _lut1_expr(x: z3.BitVecRef) -> z3.BitVecRef:
    b = x & bv64(0xFF)
    return z3.If(
        z3.ULE(b, bv64(32)), bv64(0),
        z3.If(
            z3.ULE(b, bv64(47)), bv64(1),
            z3.If(
                z3.ULE(b, bv64(57)), bv64(2),
                z3.If(
                    z3.ULE(b, bv64(64)), bv64(1),
                    z3.If(
                        z3.ULE(b, bv64(90)), bv64(2),
                        z3.If(
                            z3.ULE(b, bv64(96)), bv64(1),
                            z3.If(
                                z3.ULE(b, bv64(122)), bv64(3),
                                z3.If(
                                    z3.ULE(b, bv64(126)), bv64(1),
                                    z3.If(z3.ULE(b, bv64(223)), bv64(0), bv64(2)),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )


def _lut2_expr(x: z3.BitVecRef) -> z3.BitVecRef:
    b = x & bv64(0xFF)
    return z3.If(
        b == bv64(0), bv64(0),
        z3.If(
            z3.ULE(b, bv64(15)), bv64(1),
            z3.If(
                z3.ULE(b, bv64(63)), bv64(2),
                z3.If(
                    z3.ULE(b, bv64(127)), bv64(3),
                    z3.If(
                        z3.ULE(b, bv64(191)), bv64(4),
                        z3.If(
                            z3.ULE(b, bv64(239)), bv64(5),
                            z3.If(z3.ULE(b, bv64(254)), bv64(6), bv64(7)),
                        ),
                    ),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_bhuff_lut0",
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == _lut0_expr(init.regs[0]),
        z3.ULE(ret.regs[0], bv64(60)),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_lut1",
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == _lut1_expr(init.regs[0]),
        z3.ULE(ret.regs[0], bv64(3)),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_lut2",
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == _lut2_expr(init.regs[0]),
        z3.ULE(ret.regs[0], bv64(7)),
    ),
))


def _ch_lit_ctx(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"{callee}_{st.steps}"
    arg = st.regs[0]
    if callee == "mako_bhuff_lut0":
        clobber_caller_saved(st, tag)
        st.regs[0] = _lut0_expr(arg)
        return True
    if callee == "mako_bhuff_lut1":
        clobber_caller_saved(st, tag)
        st.regs[0] = _lut1_expr(arg)
        return True
    if callee == "mako_bhuff_lut2":
        clobber_caller_saved(st, tag)
        st.regs[0] = _lut2_expr(arg)
        return True
    return False


def _post_lit_ctx(init: SymState, ret: SymState) -> z3.BoolRef:
    mode = init.regs[0] & bv64(3)
    p1 = init.regs[1] & bv64(0xFF)
    p2 = init.regs[2] & bv64(0xFF)
    exp = z3.If(
        mode == bv64(0), p1 & bv64(0x3F),
        z3.If(
            mode == bv64(1), z3.LShR(p1, bv64(2)),
            z3.If(
                mode == bv64(2), _lut0_expr(p1) | _lut1_expr(p2),
                (_lut2_expr(p1) << bv64(3)) | _lut2_expr(p2),
            ),
        ),
    )
    return z3.And(ret.regs[0] == exp, z3.ULE(ret.regs[0], bv64(63)))


register_spec(ProofSpec(
    name="mako_bhuff_lit_ctx",
    postcond=_post_lit_ctx,
    call_handler=_ch_lit_ctx,
))


def _post_blen_decode(init: SymState, ret: SymState) -> z3.BoolRef:
    c = init.regs[0]
    exp = MAKO_ERR_INVALID
    for k in range(25, -1, -1):
        val = bv64((_BLEN_EB[k] << 32) | _BLEN_BASE[k])
        exp = z3.If(c == bv64(k), val, exp)
    return ret.regs[0] == exp


register_spec(ProofSpec(
    name="mako_bhuff_blen_decode",
    postcond=_post_blen_decode,
))


def _post_encode_dist(init: SymState, ret: SymState) -> z3.BoolRef:
    d = init.regs[0]
    r = ret.regs[0]
    ok = z3.And(z3.UGE(d, bv64(1)), z3.ULE(d, bv64(65532)))
    dsym = z3.LShR(r, bv64(32))
    ndb = z3.LShR(r, bv64(24)) & bv64(0xFF)
    ex = r & bv64(0xFFFFFF)
    # RFC 7932 §4 inverse distance decoding for NPOSTFIX=0, NDIRECT=0:
    # h = (dsym - 16) & 1, ndb_inv = 1 + ((dsym - 16) >> 1),
    # dist = ((2 + h) << ndb_inv) + ex - 3.
    dc = dsym - bv64(16)
    h = dc & bv64(1)
    ndb_inv = bv64(1) + z3.LShR(dc, bv64(1))
    decoded = ((bv64(2) + h) << ndb_inv) + ex - bv64(3)
    return z3.If(
        ok,
        z3.And(
            z3.UGE(dsym, bv64(16)), z3.ULE(dsym, bv64(43)),
            ndb == ndb_inv,
            z3.UGE(ndb, bv64(1)), z3.ULE(ndb, bv64(14)),
            z3.ULT(ex, bv64(1) << ndb),
            decoded == d,
        ),
        r == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_bhuff_encode_dist",
    postcond=_post_encode_dist,
))


def _post_encode_ilen(init: SymState, ret: SymState) -> z3.BoolRef:
    v = init.regs[0]
    r = ret.regs[0]
    exp = MAKO_ERR_INVALID
    for code in range(23, -1, -1):
        base, eb = _ILEN_BUCKETS[code]
        hi = 32768 if code == 23 else _ILEN_BUCKETS[code + 1][0] - 1
        packed = bv64((code << 32) | (eb << 24)) | (v - bv64(base))
        exp = z3.If(z3.And(z3.UGE(v, bv64(base)), z3.ULE(v, bv64(hi))), packed, exp)
    ic = z3.LShR(r, bv64(32))
    eb_out = z3.LShR(r, bv64(24)) & bv64(0xFF)
    ex_out = r & bv64(0xFFFFFF)
    return z3.And(
        r == exp,
        z3.Implies(z3.ULE(v, bv64(32768)), z3.And(
            z3.ULT(ic, bv64(24)), z3.ULE(eb_out, bv64(24)),
            z3.ULT(ex_out, bv64(1) << eb_out),
        )),
    )


register_spec(ProofSpec(
    name="mako_bhuff_encode_ilen",
    postcond=_post_encode_ilen,
))


def _post_encode_clen(init: SymState, ret: SymState) -> z3.BoolRef:
    v = init.regs[0]
    r = ret.regs[0]
    exp = MAKO_ERR_INVALID
    for code in range(23, -1, -1):
        base, eb = _CLEN_BUCKETS[code]
        hi = 65536 if code == 23 else _CLEN_BUCKETS[code + 1][0] - 1
        packed = bv64((code << 32) | (eb << 24)) | (v - bv64(base))
        exp = z3.If(z3.And(z3.UGE(v, bv64(base)), z3.ULE(v, bv64(hi))), packed, exp)
    cc = z3.LShR(r, bv64(32))
    eb_out = z3.LShR(r, bv64(24)) & bv64(0xFF)
    ex_out = r & bv64(0xFFFFFF)
    return z3.And(
        r == exp,
        z3.Implies(z3.And(z3.UGE(v, bv64(2)), z3.ULE(v, bv64(65536))), z3.And(
            z3.ULT(cc, bv64(24)), z3.ULE(eb_out, bv64(24)),
            z3.ULT(ex_out, bv64(1) << eb_out),
        )),
    )


register_spec(ProofSpec(
    name="mako_bhuff_encode_clen",
    postcond=_post_encode_clen,
))


def _post_encode_ic_full(init: SymState, ret: SymState) -> z3.BoolRef:
    ic, cc, d0 = init.regs[0], init.regs[1], init.regs[2]
    ig, cg = z3.LShR(ic, bv64(3)), z3.LShR(cc, bv64(3))
    li, lc = ic & bv64(7), cc & bv64(7)
    rows = {
        (0, 0): 2, (0, 1): 3, (0, 2): 6,
        (1, 0): 4, (1, 1): 5, (1, 2): 8,
        (2, 0): 7, (2, 1): 9, (2, 2): 10,
    }
    exp_row = bv64(10)
    for (a, b), row in rows.items():
        exp_row = z3.If(z3.And(ig == bv64(a), cg == bv64(b)), bv64(row), exp_row)
    use_imp = z3.And(d0 != bv64(0), z3.ULT(ic, bv64(8)), z3.ULT(cc, bv64(16)))
    row = z3.If(use_imp, cg, exp_row)
    ok = z3.And(z3.ULT(ic, bv64(24)), z3.ULT(cc, bv64(24)))
    exp = z3.If(ok, (row << bv64(6)) | (li << bv64(3)) | lc, MAKO_ERR_INVALID)
    return z3.And(
        ret.regs[0] == exp,
        z3.Implies(ok, z3.ULT(ret.regs[0], bv64(704))),
    )


register_spec(ProofSpec(
    name="mako_bhuff_encode_ic_full",
    postcond=_post_encode_ic_full,
))
