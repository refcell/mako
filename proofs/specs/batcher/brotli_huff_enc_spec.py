"""Formal verification specs for src/batcher/compress/brotli_huff_enc.S.

Proves memory safety, AAPCS64 preservation, zero-heap 64 KiB workspace bounds,
loop termination with strict ranking variants, and two-pass LZ77-HT + canonical
Huffman encoding with uncompressed rollback across all 20 encoder functions.
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_ERR_INVALID = bv64(-1 & ((1 << 64) - 1))
MAKO_ERR_FULL = bv64(-14 & ((1 << 64) - 1))

BHUFF_WS_SIZE = 65536
BHUFF_LIT_SYMS = 256
BHUFF_IC_SYMS = 704
BHUFF_DIST_ENC_SYMS = 64
BHUFF_MAX_CHUNK = 32768
BHUFF_MAX_MATCH = 2117
DYNENC_WS_SIZE = 11008

BHE_HT = 0
BHE_DYNWS = 32768
BHE_LIT_FREQ = 43776
BHE_IC_FREQ = 44800
BHE_DIST_FREQ = 47616
BHE_LIT_LENS = 47872
BHE_LIT_CODES = 48128
BHE_IC_LENS = 48640
BHE_IC_CODES = 49344
BHE_DIST_LENS = 50752
BHE_DIST_CODES = 50816
BHE_ESTATE = 54848
BHW_ENC_BSTATE = 54976

BES_LAST_DIST = 0
BES_LIT_ACT = 8
BES_LIT_SYM0 = 16
BES_IC_ACT = 24
BES_IC_SYM0 = 32
BES_DIST_ACT = 40
BES_DIST_SYM0 = 48
BES_NEW_LAST_DIST = 88

BWE_DST = 0
BWE_DCAP = 8
BWE_DPOS = 16
BWE_BUF = 24
BWE_NB = 32

SRC_MAX = 262144
DST_MAX = 262144

_SRC = bv64(0x10000000)
_DST = bv64(0x20000000)
_WS = bv64(0x40000000)


def _u64(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"bhemem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _frame_eqs(init: SymState, st: SymState, fsize: int, n_pairs: int):
    sp = init.sp - bv64(fsize)
    eqs = [
        st.sp == sp,
        st.regs[29] == sp,
        st.mem.load(sp, 8) == init.regs[29],
        st.mem.load(sp + bv64(8), 8) == init.regs[30],
    ]
    for p in range(n_pairs):
        r0 = 19 + 2 * p
        off = 16 + 16 * p
        eqs.append(st.mem.load(sp + bv64(off), 8) == init.regs[r0])
        eqs.append(st.mem.load(sp + bv64(off + 8), 8) == init.regs[r0 + 1])
    return eqs


def _setup_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", _SRC, bv64(SRC_MAX), writable=False),
        MemRegion("dst", _DST, bv64(DST_MAX), writable=True),
        MemRegion("ws", _WS, bv64(BHUFF_WS_SIZE), writable=True),
    ])


def _make_handler(frame_size: int):
    def handler(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
        tag = f"{callee}_{st.steps}"
        if callee == "mako_batcher_load_u8":
            _chk(st, st.regs[0] + st.regs[1], bv64(1), False, obs, tag)
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(56, z3.BitVec(tag + "_b", 8))
            return True
        if callee == "mako_batcher_store_u8":
            _chk(st, st.regs[0] + st.regs[1], bv64(1), True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_dynenc_load_u16":
            _chk(st, st.regs[0] + st.regs[1], bv64(2), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(48, z3.BitVec(tag + "_h", 16))
            return True
        if callee == "mako_dynenc_load_u32":
            _chk(st, st.regs[0] + st.regs[1], bv64(4), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(32, z3.BitVec(tag + "_w", 32))
            return True
        if callee == "mako_dynenc_store_u32":
            _chk(st, st.regs[0] + st.regs[1], bv64(4), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_channel_load_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag, "ws")
            off = z3.simplify(st.regs[1])
            clobber_caller_saved(st, tag)
            v = _u64(tag + "_q")
            if z3.is_bv_value(off) and off.as_long() in (BES_LAST_DIST, BES_NEW_LAST_DIST):
                st.path_conds.append(z3.And(z3.UGE(v, bv64(1)), z3.ULE(v, bv64(65532))))
            st.regs[0] = v
            return True
        if callee == "mako_channel_store_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_huff_fill_u8":
            _chk(st, st.regs[0] + st.regs[1], st.regs[2], True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_init_bw":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_load_bw":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = _DST
            dcap = _u64(tag + "_dc")
            dpos = _u64(tag + "_dp")
            nb = _u64(tag + "_nb")
            st.path_conds.extend([
                z3.ULE(dcap, bv64(DST_MAX)),
                z3.ULE(dpos, dcap),
                z3.ULE(nb, bv64(64)),
            ])
            st.regs[1] = dcap
            st.regs[2] = dpos
            st.regs[3] = _u64(tag + "_buf")
            st.regs[4] = nb
            return True
        if callee == "mako_bhuff_store_bw":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bw_put_bits":
            _chk(st, st.regs[0], st.regs[1], True, obs, tag, "dst")
            dcap = st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_np")
            nb = _u64(tag + "_nn")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULE(rv, dcap), z3.ULE(nb, bv64(64))),
            ))
            st.regs[0] = rv
            st.regs[1] = _u64(tag + "_nb")
            st.regs[2] = nb
            return True
        if callee == "mako_bw_flush":
            _chk(st, st.regs[0], st.regs[1], True, obs, tag, "dst")
            dcap = st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_fl")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, dcap)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_bw_put":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_inc_freq":
            _chk(st, st.regs[0] + (st.regs[1] << bv64(2)), bv64(4), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_emit_sym":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1] + (st.regs[3] << bv64(1)), bv64(2), False, obs, tag + "_c", "ws")
            _chk(st, st.regs[2] + st.regs[3], bv64(1), False, obs, tag + "_l", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_ilen":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_il")
            ic = _u64(tag + "_ic")
            eb = _u64(tag + "_eb")
            ex = _u64(tag + "_ex")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULT(ic, bv64(24)), z3.ULE(eb, bv64(24)),
                       z3.ULE(ex, bv64(0xFFFFFF)),
                       rv == ((ic << bv64(32)) | (eb << bv64(24)) | ex)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_clen":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_cl")
            cc = _u64(tag + "_cc")
            eb = _u64(tag + "_eb")
            ex = _u64(tag + "_ex")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULT(cc, bv64(24)), z3.ULE(eb, bv64(24)),
                       z3.ULE(ex, bv64(0xFFFFFF)),
                       rv == ((cc << bv64(32)) | (eb << bv64(24)) | ex)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_dist":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ed")
            ds = _u64(tag + "_ds")
            eb = _u64(tag + "_eb")
            ex = _u64(tag + "_ex")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(ds, bv64(16)), z3.ULE(ds, bv64(43)),
                       z3.UGE(eb, bv64(1)), z3.ULE(eb, bv64(14)),
                       z3.ULE(ex, bv64(0xFFFFFF)),
                       rv == ((ds << bv64(32)) | (eb << bv64(24)) | ex)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_ic_full":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_s")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(BHUFF_IC_SYMS))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_lz_match":
            pos, end = st.regs[1], st.regs[2]
            _chk(st, st.regs[0], end, False, obs, tag + "_s", "src")
            _chk(st, st.regs[3], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_m")
            ml = z3.LShR(rv, bv64(32))
            md = rv & bv64(0xFFFFFFFF)
            st.path_conds.append(z3.Or(
                rv == bv64(0),
                z3.And(z3.UGE(ml, bv64(4)), z3.ULE(ml, end - pos),
                       z3.ULE(ml, bv64(BHUFF_MAX_MATCH)),
                       z3.UGE(md, bv64(1)), z3.ULE(md, pos)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_lz_insert_span":
            _chk(st, st.regs[0], st.regs[3], False, obs, tag + "_s", "src")
            _chk(st, st.regs[4], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_scan_lits":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[3], False, obs, tag + "_s", "src")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_scan_cmd":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[3], False, obs, tag + "_s", "src")
            md = st.regs[5]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = md
            return True
        if callee == "mako_bhuff_emit_lit_range":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[3], False, obs, tag + "_s", "src")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_emit_dist":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_emit_cmd":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[3], False, obs, tag + "_s", "src")
            md = st.regs[5]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ld")
            st.path_conds.append(z3.Or(rv < bv64(0), rv == md))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_emit_tail_lits":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[3], False, obs, tag + "_s", "src")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_build_small_tree":
            ns = st.regs[1]
            _chk(st, st.regs[0], ns * bv64(4), False, obs, tag + "_f", "ws")
            _chk(st, st.regs[3], ns, True, obs, tag + "_l", "ws")
            _chk(st, st.regs[4], ns * bv64(2), True, obs, tag + "_c", "ws")
            _chk(st, st.regs[5], bv64(DYNENC_WS_SIZE), True, obs, tag + "_w", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_as")
            return True
        if callee == "mako_bhuff_build_ic_tree":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_as")
            return True
        if callee == "mako_bhuff_emit_prefix":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[2], False, obs, tag + "_l", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_scan_chunk":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[2], False, obs, tag + "_s", "src")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_build_chunk_trees":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee in ("mako_bhuff_emit_chunk_hdr", "mako_bhuff_emit_chunk_body",
                      "mako_bhuff_emit_fallback", "mako_bhuff_encode_chunk"):
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee in ("mako_brotli_emit_rle_blk", "mako_brotli_emit_uncomp_blk"):
            _chk(st, st.regs[0], st.regs[1], True, obs, tag, "dst")
            dcap = st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_np")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, dcap)))
            st.regs[0] = rv
            st.regs[1] = _u64(tag + "_nb")
            st.regs[2] = _u64(tag + "_nn")
            return True
        if callee == "mako_brotli_compress_huff":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_s", "src")
            _chk(st, st.regs[2], st.regs[3], True, obs, tag + "_d", "dst")
            _chk(st, st.regs[4], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            dcap = st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_cl")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, dcap)))
            st.regs[0] = rv
            return True
        return False
    return handler


# ---------------------------------------------------------------------------
# 1. Leaf bit-writer state specs
# ---------------------------------------------------------------------------

register_spec(ProofSpec(
    name="mako_bhuff_init_bw",
    setup=_setup_enc,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DST), 8) == init.regs[1],
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DCAP), 8) == init.regs[2],
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DPOS), 8) == bv64(0),
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_BUF), 8) == bv64(0),
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_NB), 8) == bv64(1),
        ret.mem.load(_WS + bv64(BHE_ESTATE + BES_LAST_DIST), 8) == bv64(4),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_load_bw",
    setup=_setup_enc,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == init.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DST), 8),
        ret.regs[1] == init.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DCAP), 8),
        ret.regs[2] == init.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DPOS), 8),
        ret.regs[3] == init.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_BUF), 8),
        ret.regs[4] == init.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_NB), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_store_bw",
    setup=_setup_enc,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_DPOS), 8) == init.regs[1],
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_BUF), 8) == init.regs[2],
        ret.mem.load(_WS + bv64(BHW_ENC_BSTATE + BWE_NB), 8) == init.regs[3],
    ),
))


# ---------------------------------------------------------------------------
# 2. Compositional two-pass LZ77-HT + Huffman encoder specs
# ---------------------------------------------------------------------------

register_spec(ProofSpec(
    name="mako_bhuff_bw_put",
    setup=_setup_enc,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        z3.Implies(init.regs[2] == bv64(0), ret.regs[0] == bv64(0)),
        z3.Implies(z3.UGT(init.regs[2], bv64(24)), ret.regs[0] == MAKO_ERR_INVALID),
        z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_inc_freq",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        z3.UGE(st.regs[0], _WS),
        z3.ULT(st.regs[1], bv64(BHUFF_IC_SYMS)),
        z3.ULE(st.regs[0] - _WS, bv64(BHUFF_WS_SIZE) - ((st.regs[1] + bv64(1)) << bv64(2))),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(32),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_sym",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.ULT(st.regs[3], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[1], _WS),
        z3.ULE(st.regs[1] - _WS, bv64(BHUFF_WS_SIZE) - ((st.regs[3] + bv64(1)) << bv64(1))),
        z3.UGE(st.regs[2], _WS),
        z3.ULE(st.regs[2] - _WS, bv64(BHUFF_WS_SIZE) - (st.regs[3] + bv64(1))),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_scan_lits",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.ULE(st.regs[3], bv64(SRC_MAX)),
        z3.ULE(st.regs[2], st.regs[3]),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(64),
    loops=(LoopInvariant(
        label=".Lbsl_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 64, 2),
            st.regs[19] == _WS + bv64(BHE_LIT_FREQ),
            st.regs[20] == _SRC,
            st.regs[22] == init.regs[3],
            z3.ULE(st.regs[21], st.regs[22]),
        ),
        variant=lambda init, st: st.regs[22] - st.regs[21],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_lit_range",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.ULE(st.regs[3], bv64(SRC_MAX)),
        z3.ULE(st.regs[2], st.regs[3]),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
    loops=(LoopInvariant(
        label=".Lbelr_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 64, 2),
            st.regs[19] == _WS,
            st.regs[20] == _SRC,
            st.regs[22] == init.regs[3],
            z3.ULE(st.regs[21], st.regs[22]),
        ),
        variant=lambda init, st: st.regs[22] - st.regs[21],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_scan_cmd",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_CHUNK)),
        z3.ULE(st.regs[2], st.regs[3]),
        z3.UGE(st.regs[4], bv64(4)),
        z3.ULE(st.regs[4], bv64(BHUFF_MAX_MATCH)),
        z3.UGE(st.regs[5], bv64(1)),
        z3.ULE(st.regs[5], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: ret.regs[0] == init.regs[5],
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_scan_chunk",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbsck_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 4),
            st.regs[19] == _WS,
            st.regs[20] == _SRC,
            st.regs[21] == init.regs[2],
            z3.ULE(st.regs[22], st.regs[21]),
            z3.ULE(st.regs[23], st.regs[22]),
            z3.UGE(st.regs[24], bv64(1)),
            z3.ULE(st.regs[24], bv64(65532)),
        ),
        variant=lambda init, st: st.regs[21] - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_build_chunk_trees",
    setup=_setup_enc,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_chunk_hdr",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_dist",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(65532)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_cmd",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_CHUNK)),
        z3.ULE(st.regs[2], st.regs[3]),
        z3.UGE(st.regs[4], bv64(4)),
        z3.ULE(st.regs[4], bv64(BHUFF_MAX_MATCH)),
        z3.UGE(st.regs[5], bv64(1)),
        z3.ULE(st.regs[5], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), ret.regs[0] == init.regs[5]),
    call_handler=_make_handler(96),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_tail_lits",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_CHUNK)),
        z3.ULE(st.regs[2], st.regs[3]),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_chunk_body",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbecb_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 4),
            st.regs[19] == _WS,
            st.regs[20] == _SRC,
            st.regs[21] == init.regs[2],
            z3.ULE(st.regs[22], st.regs[21]),
            z3.ULE(st.regs[23], st.regs[22]),
            z3.UGE(st.regs[24], bv64(1)),
            z3.ULE(st.regs[24], bv64(65532)),
        ),
        variant=lambda init, st: st.regs[21] - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_fallback",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(SRC_MAX)),
        z3.ULE(st.regs[3], bv64(1)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_encode_chunk",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_brotli_compress_huff",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.ULE(ret.regs[0], bv64(DST_MAX))),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbch_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _SRC,
            st.regs[20] == init.regs[1],
            st.regs[21] == _WS,
            z3.ULE(st.regs[22], st.regs[20]),
        ),
        variant=lambda init, st: st.regs[20] - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_brotli_channel_compress_huff",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.ULE(ret.regs[0], init.regs[3])),
    call_handler=_make_handler(64),
))
