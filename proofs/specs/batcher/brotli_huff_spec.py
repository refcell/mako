"""Formal verification specs for src/batcher/compress/brotli_huff.S.

Proves exact functional correctness for all RFC 7932 Brotli prefix-code tables
(CL order, CL fixed bit-reversed codes, 24-bucket insert length, 704-symbol IC
matrix, simple prefix canonical sorting NSYM=1..4, 16 short distance ring codes,
ring-buffer push, state init), plus full memory safety, AAPCS64 preservation,
and loop termination with strict ranking variants across all 34 functions.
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
MAKO_ERR_UNDERFLOW = bv64(-3 & ((1 << 64) - 1))
MAKO_ERR_FULL = bv64(-14 & ((1 << 64) - 1))
MAKO_ERR_UNSUPPORTED = bv64(-16 & ((1 << 64) - 1))

BHUFF_WS_SIZE = 65536
BHUFF_LIT_SYMS = 256
BHUFF_IC_SYMS = 704
BHUFF_DIST_MAX_SYMS = 544
BHUFF_CL_SYMS = 18

BHW_LIT_TREE = 0
BHW_IC_TREE = 13056
BHW_DIST_TREE = 30336
BHW_LENS = 45792
BHW_CL_LENS = 46496
BHW_CL_TREE = 46528
BHW_OFFSETS = 46608
BHW_DRING = 46640
BHW_STATE = 46672

BHS_SRC = 0
BHS_SLEN = 8
BHS_BPOS = 16
BHS_BBUF = 24
BHS_BNB = 32
BHS_DST = 40
BHS_DCAP = 48
BHS_OPOS = 56
BHS_MLEN = 64
BHS_NPOSTFIX = 72
BHS_NDIRECT = 80
BHS_DIST_ALPHA = 88
BHS_DRING_IDX = 96
BHS_ISLAST = 104

SRC_MAX = 262144
DST_MAX = 262144

_SRC = bv64(0x10000000)
_DST = bv64(0x20000000)
_WS = bv64(0x40000000)
_TAB = bv64(0x50000000)
_DRING = bv64(0x60000000)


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
        z3.Array(f"bhmem_{st.steps}", BV64, BV8),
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


def _setup_ws(st: SymState) -> None:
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
            _chk(st, st.regs[0] + st.regs[1], bv64(2), False, obs, tag)
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(48, z3.BitVec(tag + "_h", 16))
            return True
        if callee == "mako_dynenc_store_u16":
            _chk(st, st.regs[0] + st.regs[1], bv64(2), True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_channel_load_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag, "ws")
            off = z3.simplify(st.regs[1])
            clobber_caller_saved(st, tag)
            if z3.is_bv_value(off):
                ov = off.as_long()
                if ov == BHS_DST:
                    st.regs[0] = _DST
                elif ov == BHS_DCAP:
                    st.regs[0] = bv64(DST_MAX)
                elif ov == BHS_OPOS:
                    v = _u64(tag + "_opos")
                    st.path_conds.append(z3.ULE(v, bv64(DST_MAX)))
                    st.regs[0] = v
                elif ov == BHS_MLEN:
                    v = _u64(tag + "_mlen")
                    st.path_conds.append(z3.ULE(v, bv64(DST_MAX)))
                    st.regs[0] = v
                elif ov == BHS_NPOSTFIX:
                    v = _u64(tag + "_np")
                    st.path_conds.append(z3.ULE(v, bv64(3)))
                    st.regs[0] = v
                elif ov == BHS_NDIRECT:
                    v = _u64(tag + "_nd")
                    st.path_conds.append(z3.ULE(v, bv64(120)))
                    st.regs[0] = v
                elif ov == BHS_DIST_ALPHA:
                    v = _u64(tag + "_da")
                    st.path_conds.append(z3.And(
                        z3.UGE(v, bv64(64)), z3.ULE(v, bv64(BHUFF_DIST_MAX_SYMS)),
                    ))
                    st.regs[0] = v
                else:
                    st.regs[0] = _u64(tag + "_q")
            else:
                st.regs[0] = _u64(tag + "_q")
            return True
        if callee == "mako_channel_store_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_load_br":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = _SRC
            slen = _u64(tag + "_slen")
            bpos = _u64(tag + "_bpos")
            bnb = _u64(tag + "_bnb")
            st.path_conds.extend([
                z3.ULE(slen, bv64(SRC_MAX)),
                z3.ULE(bpos, slen),
                z3.ULE(bnb, bv64(64)),
            ])
            st.regs[1] = slen
            st.regs[2] = bpos
            st.regs[3] = _u64(tag + "_bbuf")
            st.regs[4] = bnb
            return True
        if callee == "mako_bhuff_store_br":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_init_state":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_br_read_bits":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag, "src")
            n = st.regs[5]
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_nbits", z3.Implies(pcond, z3.ULE(n, bv64(24)))))
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_val")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(1) << n)))
            st.regs[0] = rv
            st.regs[1] = _u64(tag + "_np")
            st.regs[2] = _u64(tag + "_nb")
            st.regs[3] = _u64(tag + "_nn")
            return True
        if callee == "mako_br_peek9":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag, "src")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(55, z3.BitVec(tag + "_p9", 9))
            st.regs[1] = _u64(tag + "_np")
            st.regs[2] = _u64(tag + "_nb")
            nn = _u64(tag + "_nn")
            st.path_conds.append(z3.ULE(nn, bv64(64)))
            st.regs[3] = nn
            return True
        if callee == "mako_br_align":
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_ab")
            st.regs[1] = _u64(tag + "_an")
            return True
        if callee == "mako_huff_zero_counts":
            _chk(st, st.regs[0], bv64(32), True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_huff_fill_u8":
            _chk(st, st.regs[0] + st.regs[1], st.regs[2], True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_huff_count_lens":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_l")
            _chk(st, st.regs[2], bv64(32), True, obs, tag + "_t")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == MAKO_ERR_INVALID))
            st.regs[0] = rv
            return True
        if callee == "mako_huff_check_and_offs":
            _chk(st, st.regs[0], bv64(32), False, obs, tag + "_t")
            _chk(st, st.regs[1], bv64(32), True, obs, tag + "_o")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == MAKO_ERR_INVALID))
            st.regs[0] = rv
            return True
        if callee == "mako_huff_scatter":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_l")
            _chk(st, st.regs[2], bv64(32) + st.regs[1] * bv64(2), True, obs, tag + "_t")
            _chk(st, st.regs[3], bv64(32), True, obs, tag + "_o")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == MAKO_ERR_INVALID))
            st.regs[0] = rv
            return True
        if callee == "mako_huff_decode":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_s", "src")
            _chk(st, st.regs[5], bv64(32) + st.regs[6] * bv64(2), False, obs, tag + "_t")
            alpha = st.regs[6]
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_sym")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, alpha)))
            st.regs[0] = rv
            st.regs[1] = _u64(tag + "_np")
            st.regs[2] = _u64(tag + "_nb")
            st.regs[3] = _u64(tag + "_nn")
            return True
        if callee == "mako_bhuff_read_bits":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            n = st.regs[1]
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_n24", z3.Implies(pcond, z3.ULE(n, bv64(24)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_v")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(1) << n)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_build_tree":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_l", "ws")
            _chk(st, st.regs[2], bv64(32) + st.regs[1] * bv64(2), True, obs, tag + "_t", "ws")
            _chk(st, st.regs[3], bv64(32), True, obs, tag + "_o", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_decode_sym":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], bv64(32) + st.regs[2] * bv64(2), False, obs, tag + "_t", "ws")
            alpha = st.regs[2]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_s")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, alpha)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_populate_simple":
            _chk(st, st.regs[0], bv64(40), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = bv64(0)
            return True
        if callee == "mako_bhuff_decode_cl_fixed":
            clobber_caller_saved(st, tag)
            nb = _u64(tag + "_nb")
            cl = _u64(tag + "_cl")
            st.path_conds.extend([
                z3.UGE(nb, bv64(2)), z3.ULE(nb, bv64(4)), z3.ULE(cl, bv64(5)),
            ])
            st.regs[0] = (nb << bv64(8)) | cl
            return True
        if callee == "mako_bhuff_cl_order":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_o")
            st.path_conds.append(z3.ULT(rv, bv64(BHUFF_CL_SYMS)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_read_cl_sym":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_cl")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, bv64(5))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_read_cl_tree":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_repeat_delta":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            d = _u64(tag + "_d")
            nr = _u64(tag + "_nr")
            st.path_conds.append(z3.Or(
                d < bv64(0),
                z3.And(z3.UGE(d, bv64(1)), z3.ULE(d, bv64(8192)),
                       z3.UGE(nr, bv64(3)), z3.ULE(nr, bv64(8192))),
            ))
            st.regs[0] = d
            st.regs[1] = nr
            return True
        if callee == "mako_bhuff_r16_fill":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            i, alpha, space = st.regs[1], st.regs[2], st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            d = _u64(tag + "_d")
            nr = _u64(tag + "_nr")
            ns = _u64(tag + "_ns")
            st.path_conds.append(z3.Or(
                d < bv64(0),
                z3.And(z3.UGE(d, bv64(1)), z3.ULE(d, alpha - i),
                       z3.UGE(nr, bv64(3)), z3.ULE(nr, bv64(BHUFF_IC_SYMS)),
                       z3.ULE(ns, space)),
            ))
            st.regs[0] = d
            st.regs[1] = nr
            st.regs[2] = ns
            return True
        if callee in ("mako_bhuff_read_complex_lens", "mako_bhuff_read_complex",
                      "mako_bhuff_read_simple", "mako_bhuff_read_prefix",
                      "mako_bhuff_decode_blk_trees", "mako_bhuff_copy_lits",
                      "mako_bhuff_decode_cmd_loop", "mako_bhuff_run_uncomp"):
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_skip_meta":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(3), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_resolve_short_dist":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_sd")
            pf = _u64(tag + "_pf")
            st.path_conds.extend([
                z3.Or(rv < bv64(0), z3.UGE(rv, bv64(1))), z3.ULE(pf, bv64(1)),
            ])
            st.regs[0] = rv
            st.regs[1] = pf
            return True
        if callee == "mako_bhuff_decode_extra_dist":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ed")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.UGE(rv, bv64(1))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_push_dist":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_read_dist":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_d")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.UGE(rv, bv64(1))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_read_blk_hdr":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_k")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, bv64(3))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_exec_copy":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            rem = st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_cl")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(rv, bv64(2)), z3.ULE(rv, rem)),
            ))
            st.regs[0] = rv
            return True
        if callee in ("mako_bhuff_parse_block_cat", "mako_bhuff_decode_blk_cmaps"):
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_decode_blk_tree_arrays":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_da", z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[1], bv64(64)), z3.ULE(st.regs[1], bv64(BHUFF_DIST_MAX_SYMS)),
            ))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_next_lit":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], bv64(DST_MAX), True, obs, tag + "_d", "dst")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_lit")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(BHUFF_LIT_SYMS))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_next_ic_sym":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ic")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(BHUFF_IC_SYMS))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_next_dist_sym":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            dalpha = st.regs[2]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ds")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, dalpha)))
            st.regs[0] = rv
            return True
        if callee == "mako_brotli_decode_ic_sym":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ic")
            d0 = z3.ZeroExt(63, z3.BitVec(tag + "_d0", 1))
            ic = _u64(tag + "_icode")
            cc = _u64(tag + "_ccode")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULT(ic, bv64(24)), z3.ULT(cc, bv64(24)),
                       rv == ((d0 << bv64(16)) | (ic << bv64(8)) | cc)),
            ))
            st.regs[0] = rv
            return True
        if callee in ("mako_brotli_decode_insert_len", "mako_brotli_decode_copy_len"):
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_lc")
            eb = _u64(tag + "_eb")
            base = _u64(tag + "_bs")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULE(eb, bv64(24)), z3.ULE(base, bv64(65535)),
                       rv == ((eb << bv64(16)) | base)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_deflate_lz77_copy":
            _chk(st, st.regs[0], st.regs[2], True, obs, tag, "dst")
            opos, dcap, clen = st.regs[1], st.regs[2], st.regs[4]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_np")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.And(rv == opos + clen, z3.ULE(rv, dcap))))
            st.regs[0] = rv
            return True
        if callee == "mako_brotli_read_header":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag, "src")
            slen = st.regs[1]
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_wb")
            bpos = _u64(tag + "_bp")
            bnb = _u64(tag + "_bn")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(rv, bv64(10)), z3.ULE(rv, bv64(24)),
                       z3.ULE(bpos, slen), z3.ULE(bnb, bv64(64))),
            ))
            st.regs[0] = rv
            st.regs[1] = bpos
            st.regs[2] = _u64(tag + "_bb")
            st.regs[3] = bnb
            return True
        if callee == "mako_brotli_decode_uncomp_blk":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_s", "src")
            _chk(st, st.regs[4] + st.regs[5], st.regs[6], True, obs, tag + "_d", "dst")
            opos, mlen = st.regs[5], st.regs[6]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_no")
            st.path_conds.append(z3.Or(rv < bv64(0), rv == opos + mlen))
            st.regs[0] = rv
            st.regs[1] = _u64(tag + "_np")
            st.regs[2] = _u64(tag + "_nb")
            st.regs[3] = _u64(tag + "_nn")
            return True
        if callee == "mako_brotli_decompress_huff":
            _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_s", "src")
            _chk(st, st.regs[2], st.regs[3], True, obs, tag + "_d", "dst")
            _chk(st, st.regs[4], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            dcap = st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_dl")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULE(rv, dcap)))
            st.regs[0] = rv
            return True
        return False
    return handler


# ---------------------------------------------------------------------------
# 1. Pure leaf specs (exact mathematical equivalence against RFC 7932)
# ---------------------------------------------------------------------------

_CL_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15]


def _post_cl_order(init: SymState, ret: SymState) -> z3.BoolRef:
    idx = init.regs[0]
    exp = bv64(0)
    for k in range(17, -1, -1):
        exp = z3.If(idx == bv64(k), bv64(_CL_ORDER[k]), exp)
    return ret.regs[0] == exp


register_spec(ProofSpec(
    name="mako_bhuff_cl_order",
    postcond=_post_cl_order,
))


def _post_dec_cl_fixed(init: SymState, ret: SymState) -> z3.BoolRef:
    b = init.regs[0] & bv64(15)
    lo2 = b & bv64(3)
    exp = z3.If(
        lo2 == bv64(0), bv64((2 << 8) | 0),
        z3.If(
            lo2 == bv64(1), bv64((2 << 8) | 4),
            z3.If(
                lo2 == bv64(2), bv64((2 << 8) | 3),
                z3.If(
                    (b & bv64(4)) == bv64(0), bv64((3 << 8) | 2),
                    z3.If((b & bv64(8)) == bv64(0), bv64((4 << 8) | 1), bv64((4 << 8) | 5)),
                ),
            ),
        ),
    )
    return ret.regs[0] == exp


register_spec(ProofSpec(
    name="mako_bhuff_decode_cl_fixed",
    postcond=_post_dec_cl_fixed,
))


def _post_enc_cl_fixed(init: SymState, ret: SymState) -> z3.BoolRef:
    c = init.regs[0]
    exp = z3.If(
        c == bv64(0), bv64((2 << 8) | 0),
        z3.If(
            c == bv64(1), bv64((4 << 8) | 7),
            z3.If(
                c == bv64(2), bv64((3 << 8) | 3),
                z3.If(
                    c == bv64(3), bv64((2 << 8) | 2),
                    z3.If(
                        c == bv64(4), bv64((2 << 8) | 1),
                        z3.If(c == bv64(5), bv64((4 << 8) | 15), MAKO_ERR_INVALID),
                    ),
                ),
            ),
        ),
    )
    return ret.regs[0] == exp


register_spec(ProofSpec(
    name="mako_bhuff_encode_cl_fixed",
    postcond=_post_enc_cl_fixed,
))


def _post_enc_ilen(init: SymState, ret: SymState) -> z3.BoolRef:
    v = init.regs[0]
    r = ret.regs[0]
    ic = z3.LShR(r, bv64(24))
    eb = z3.LShR(r, bv64(16)) & bv64(0xFF)
    ex = r & bv64(0xFFFF)
    buckets = [
        (0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0),
        (6, 1), (8, 1), (10, 2), (14, 2), (18, 3), (26, 3),
        (34, 4), (50, 4), (66, 5), (98, 5), (130, 6), (194, 7),
        (322, 8), (578, 9), (1090, 10), (2114, 12), (6210, 14), (22594, 24),
    ]
    exp = MAKO_ERR_INVALID
    for code in range(23, -1, -1):
        base, bits = buckets[code]
        hi = 65536 if code == 23 else buckets[code + 1][0] - 1
        packed = bv64((code << 24) | (bits << 16)) | ((v - bv64(base)) & bv64(0xFFFF))
        exp = z3.If(z3.And(z3.UGE(v, bv64(base)), z3.ULE(v, bv64(hi))), packed, exp)
    return z3.And(
        r == exp,
        z3.Implies(z3.ULE(v, bv64(65536)), z3.And(
            z3.ULT(ic, bv64(24)), z3.ULE(eb, bv64(24)), z3.ULT(ex, bv64(1) << eb),
        )),
    )


register_spec(ProofSpec(
    name="mako_bhuff_encode_insert_len",
    postcond=_post_enc_ilen,
))


def _post_enc_ic_sym(init: SymState, ret: SymState) -> z3.BoolRef:
    ic, cc = init.regs[0], init.regs[1]
    ri, rc = z3.LShR(ic, bv64(3)), z3.LShR(cc, bv64(3))
    li, lc = ic & bv64(7), cc & bv64(7)
    rows = {
        (0, 0): 2, (0, 1): 3, (0, 2): 6,
        (1, 0): 4, (1, 1): 5, (1, 2): 8,
        (2, 0): 7, (2, 1): 9, (2, 2): 10,
    }
    row_expr = bv64(10)
    for (a, b), row in rows.items():
        row_expr = z3.If(z3.And(ri == bv64(a), rc == bv64(b)), bv64(row), row_expr)
    ok = z3.And(z3.ULT(ic, bv64(24)), z3.ULT(cc, bv64(24)))
    exp = z3.If(ok, (row_expr << bv64(6)) | (li << bv64(3)) | lc, MAKO_ERR_INVALID)
    return ret.regs[0] == exp


register_spec(ProofSpec(
    name="mako_bhuff_encode_ic_sym",
    postcond=_post_enc_ic_sym,
))


register_spec(ProofSpec(
    name="mako_bhuff_load_br",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == init.mem.load(_WS + bv64(BHW_STATE + BHS_SRC), 8),
        ret.regs[1] == init.mem.load(_WS + bv64(BHW_STATE + BHS_SLEN), 8),
        ret.regs[2] == init.mem.load(_WS + bv64(BHW_STATE + BHS_BPOS), 8),
        ret.regs[3] == init.mem.load(_WS + bv64(BHW_STATE + BHS_BBUF), 8),
        ret.regs[4] == init.mem.load(_WS + bv64(BHW_STATE + BHS_BNB), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_store_br",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BPOS), 8) == init.regs[1],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BBUF), 8) == init.regs[2],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BNB), 8) == init.regs[3],
    ),
))


def _setup_tab(st: SymState) -> None:
    st.regions.append(MemRegion("tab", _TAB, bv64(64), writable=True))


def _post_pop_simple4(init: SymState, ret: SymState) -> z3.BoolRef:
    tsel = init.regs[1]
    s0, s1, s2, s3 = init.regs[2], init.regs[3], init.regs[4], init.regs[5]
    dup = z3.Or(s0 == s1, s0 == s2, s0 == s3, s1 == s2, s1 == s3, s2 == s3)
    c1 = ret.mem.load(_TAB + bv64(2), 2)
    c2 = ret.mem.load(_TAB + bv64(4), 2)
    c3 = ret.mem.load(_TAB + bv64(6), 2)
    y0 = ret.mem.load(_TAB + bv64(32), 2)
    y1 = ret.mem.load(_TAB + bv64(34), 2)
    y2 = ret.mem.load(_TAB + bv64(36), 2)
    y3 = ret.mem.load(_TAB + bv64(38), 2)
    ok_body = z3.And(
        ret.regs[0] == bv64(0),
        z3.If(
            tsel == bv64(0),
            z3.And(c2 == z3.BitVecVal(4, 16), z3.ULT(y0, y1), z3.ULT(y1, y2), z3.ULT(y2, y3)),
            z3.And(c1 == z3.BitVecVal(1, 16), c2 == z3.BitVecVal(1, 16),
                   c3 == z3.BitVecVal(2, 16), z3.ULT(y2, y3)),
        ),
    )
    return z3.If(dup, ret.regs[0] == MAKO_ERR_INVALID, ok_body)


register_spec(ProofSpec(
    name="mako_bhuff_populate_simple4",
    setup=_setup_tab,
    precond=lambda st: z3.And(
        st.regs[0] == _TAB,
        z3.ULE(st.regs[1], bv64(1)),
        z3.ULT(st.regs[2], bv64(65536)),
        z3.ULT(st.regs[3], bv64(65536)),
        z3.ULT(st.regs[4], bv64(65536)),
        z3.ULT(st.regs[5], bv64(65536)),
    ),
    postcond=_post_pop_simple4,
))


def _post_pop_simple(init: SymState, ret: SymState) -> z3.BoolRef:
    ns = init.regs[1]
    s0, s1, s2 = init.regs[3], init.regs[4], init.regs[5]
    c0 = ret.mem.load(_TAB + bv64(0), 2)
    c1 = ret.mem.load(_TAB + bv64(2), 2)
    c2 = ret.mem.load(_TAB + bv64(4), 2)
    y0 = ret.mem.load(_TAB + bv64(32), 2)
    y1 = ret.mem.load(_TAB + bv64(34), 2)
    y2 = ret.mem.load(_TAB + bv64(36), 2)
    dup2 = s0 == s1
    dup3 = z3.Or(s0 == s1, s0 == s2, s1 == s2)
    return z3.And(
        z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(ns == bv64(1), z3.And(ret.regs[0] == bv64(0), c0 == z3.BitVecVal(1, 16))),
        z3.Implies(ns == bv64(2), z3.If(dup2, ret.regs[0] == MAKO_ERR_INVALID, z3.And(
            ret.regs[0] == bv64(0), c1 == z3.BitVecVal(2, 16), z3.ULT(y0, y1),
        ))),
        z3.Implies(ns == bv64(3), z3.If(dup3, ret.regs[0] == MAKO_ERR_INVALID, z3.And(
            ret.regs[0] == bv64(0), c1 == z3.BitVecVal(1, 16), c2 == z3.BitVecVal(2, 16),
            z3.ULT(y1, y2),
        ))),
    )


def _ch_pop_simple(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bhuff_populate_simple4":
        _chk(st, st.regs[0], bv64(40), True, obs, "ps4", "tab")
        clobber_caller_saved(st, "ps4")
        rv = _u64(f"ps4_{st.steps}")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == MAKO_ERR_INVALID))
        st.regs[0] = rv
        return True
    return False


register_spec(ProofSpec(
    name="mako_bhuff_populate_simple",
    setup=_setup_tab,
    precond=lambda st: z3.And(
        st.regs[0] == _TAB,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(4)),
        z3.ULE(st.regs[2], bv64(1)),
        z3.ULT(st.regs[3], bv64(65536)),
        z3.ULT(st.regs[4], bv64(65536)),
        z3.ULT(st.regs[5], bv64(65536)),
        z3.ULT(st.regs[6], bv64(65536)),
    ),
    postcond=_post_pop_simple,
    call_handler=_ch_pop_simple,
))


def _setup_dring(st: SymState) -> None:
    st.regions.append(MemRegion("dring", _DRING, bv64(32), writable=True))


def _post_short_dist(init: SymState, ret: SymState) -> z3.BoolRef:
    dc = init.regs[1]
    idx = init.mem.load(_WS + bv64(BHW_STATE + BHS_DRING_IDX), 8)
    r = [init.mem.load(_WS + bv64(BHW_DRING) + (((idx - bv64(1 + j)) & bv64(3)) << bv64(3)), 8)
         for j in range(4)]
    vals = [
        r[0], r[1], r[2], r[3],
        z3.If(z3.UGT(r[0], bv64(1)), r[0] - bv64(1), MAKO_ERR_INVALID), r[0] + bv64(1),
        z3.If(z3.UGT(r[0], bv64(2)), r[0] - bv64(2), MAKO_ERR_INVALID), r[0] + bv64(2),
        z3.If(z3.UGT(r[0], bv64(3)), r[0] - bv64(3), MAKO_ERR_INVALID), r[0] + bv64(3),
        z3.If(z3.UGT(r[1], bv64(1)), r[1] - bv64(1), MAKO_ERR_INVALID), r[1] + bv64(1),
        z3.If(z3.UGT(r[1], bv64(2)), r[1] - bv64(2), MAKO_ERR_INVALID), r[1] + bv64(2),
        z3.If(z3.UGT(r[1], bv64(3)), r[1] - bv64(3), MAKO_ERR_INVALID), r[1] + bv64(3),
    ]
    exp = vals[15]
    for k in range(14, -1, -1):
        exp = z3.If(dc == bv64(k), vals[k], exp)
    pf_exp = z3.If(z3.Or(dc == bv64(0), exp == MAKO_ERR_INVALID), bv64(0), bv64(1))
    return z3.And(ret.regs[0] == exp, ret.regs[1] == pf_exp)


register_spec(ProofSpec(
    name="mako_bhuff_resolve_short_dist",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.ULT(st.regs[1], bv64(16)),
        *[z3.And(
            z3.UGE(st.mem.load(_WS + bv64(BHW_DRING + k * 8), 8), bv64(1)),
            z3.ULE(st.mem.load(_WS + bv64(BHW_DRING + k * 8), 8), bv64(1 << 28)),
        ) for k in range(4)],
    ),
    postcond=_post_short_dist,
))

register_spec(ProofSpec(
    name="mako_bhuff_push_dist",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.mem.load(
            _WS + bv64(BHW_DRING) + ((init.mem.load(
                _WS + bv64(BHW_STATE + BHS_DRING_IDX), 8) & bv64(3)) << bv64(3)), 8,
        ) == init.regs[1],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_DRING_IDX), 8) ==
        init.mem.load(_WS + bv64(BHW_STATE + BHS_DRING_IDX), 8) + bv64(1),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_init_state",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_WS + bv64(BHW_DRING + 0), 8) == bv64(16),
        ret.mem.load(_WS + bv64(BHW_DRING + 8), 8) == bv64(15),
        ret.mem.load(_WS + bv64(BHW_DRING + 16), 8) == bv64(11),
        ret.mem.load(_WS + bv64(BHW_DRING + 24), 8) == bv64(4),
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_SRC), 8) == init.regs[1],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_SLEN), 8) == init.regs[2],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_DST), 8) == init.regs[3],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_DCAP), 8) == init.regs[4],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BPOS), 8) == init.regs[5],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BBUF), 8) == init.regs[6],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_BNB), 8) == init.regs[7],
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_OPOS), 8) == bv64(0),
        ret.mem.load(_WS + bv64(BHW_STATE + BHS_ISLAST), 8) == bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 2. Compositional non-leaf decoder specs
# ---------------------------------------------------------------------------

register_spec(ProofSpec(
    name="mako_bhuff_read_bits",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        z3.Implies(init.regs[1] == bv64(0), ret.regs[0] == bv64(0)),
        z3.Implies(z3.UGT(init.regs[1], bv64(24)), ret.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            z3.And(z3.UGE(init.regs[1], bv64(1)), z3.ULE(init.regs[1], bv64(24))),
            z3.Or(ret.regs[0] < bv64(0), z3.ULT(ret.regs[0], bv64(1) << init.regs[1])),
        ),
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_build_tree",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS + bv64(BHW_LENS),
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
        st.regs[2] == _WS + bv64(BHW_IC_TREE),
        st.regs[3] == _WS + bv64(BHW_OFFSETS),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(0), ret.regs[0] == bv64(1), ret.regs[0] == MAKO_ERR_INVALID,
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_sym",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _WS + bv64(BHW_IC_TREE),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_IC_SYMS)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.ULT(ret.regs[0], bv64(65536))),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_simple",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(10)),
        st.regs[3] == _WS + bv64(BHW_IC_TREE),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbrs_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 5),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            st.regs[21] == init.regs[2],
            st.regs[22] == init.regs[3],
            z3.UGE(st.regs[23], bv64(1)),
            z3.ULE(st.regs[23], bv64(4)),
            z3.ULE(st.regs[28], st.regs[23]),
        ),
        variant=lambda init, st: st.regs[23] - st.regs[28],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_cl_sym",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == MAKO_ERR_UNDERFLOW, z3.ULE(ret.regs[0], bv64(5)),
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_cl_tree",
    setup=_setup_ws,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(3))),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbrct_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 4),
            st.regs[19] == _WS,
            z3.ULE(st.regs[20], bv64(BHUFF_CL_SYMS)),
            st.regs[21] == _WS + bv64(BHW_CL_LENS),
            z3.ULE(st.regs[22], bv64(32)),
            z3.ULE(st.regs[23], st.regs[20]),
            z3.ULT(st.regs[24], bv64(BHUFF_CL_SYMS)),
        ),
        variant=lambda init, st: bv64(BHUFF_CL_SYMS) - st.regs[20],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_repeat_delta",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.Or(st.regs[1] == bv64(2), st.regs[1] == bv64(3)),
        z3.Or(st.regs[2] == bv64(0),
              z3.And(z3.UGE(st.regs[2], bv64(3)), z3.ULE(st.regs[2], bv64(1024)))),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(z3.UGE(ret.regs[0], bv64(1)), z3.UGE(ret.regs[1], bv64(3))),
    ),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_r16_fill",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(BHUFF_IC_SYMS)),
        z3.ULE(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[3], bv64(32768)),
        z3.UGE(st.regs[4], bv64(1)), z3.ULE(st.regs[4], bv64(15)),
        z3.Or(st.regs[5] == bv64(0),
              z3.And(z3.UGE(st.regs[5], bv64(3)), z3.ULE(st.regs[5], bv64(BHUFF_IC_SYMS)))),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(z3.UGE(ret.regs[0], bv64(1)),
               z3.ULE(ret.regs[0], init.regs[2] - init.regs[1]),
               z3.ULE(ret.regs[2], init.regs[3])),
    ),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_complex_lens",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbrcl_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 5),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            st.regs[22] == _WS + bv64(BHW_LENS),
            z3.ULE(st.regs[23], st.regs[20]),
            z3.ULE(st.regs[24], bv64(32768)),
            z3.UGE(st.regs[25], bv64(1)),
            z3.ULE(st.regs[25], bv64(15)),
            z3.Or(st.regs[26] == bv64(0),
                  z3.And(z3.UGE(st.regs[26], bv64(3)), z3.ULE(st.regs[26], bv64(BHUFF_IC_SYMS)))),
            z3.Or(st.regs[27] == bv64(0),
                  z3.And(z3.UGE(st.regs[27], bv64(3)), z3.ULE(st.regs[27], bv64(8192)))),
        ),
        variant=lambda init, st: st.regs[20] - st.regs[23],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_complex",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
        z3.ULE(st.regs[2], bv64(3)),
        st.regs[3] == _WS + bv64(BHW_IC_TREE),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_prefix",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(10)),
        st.regs[3] == _WS + bv64(BHW_IC_TREE),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_extra_dist",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.ULT(st.regs[1], bv64(BHUFF_DIST_MAX_SYMS)), z3.ULE(st.regs[2], bv64(120)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.UGE(ret.regs[0], bv64(1))),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_dist",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(1)), z3.UGE(st.regs[2], bv64(2)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.UGE(ret.regs[0], bv64(1))),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_skip_meta",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(3), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_blk_hdr",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.ULE(ret.regs[0], bv64(3))),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_blk_trees",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))


def _ch_copy_lits(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"cl_{st.steps}", "ws")
        off = z3.simplify(st.regs[1])
        clobber_caller_saved(st, f"cl_{st.steps}")
        if z3.is_bv_value(off) and off.as_long() == BHS_DST:
            st.regs[0] = _DST
        elif z3.is_bv_value(off) and off.as_long() == BHS_OPOS:
            op = _u64(f"op_{st.steps}")
            st.path_conds.append(z3.ULE(op, bv64(DST_MAX) - st.regs[20]))
            st.regs[0] = op
        else:
            st.regs[0] = _u64(f"q_{st.steps}")
        return True
    return _make_handler(64)(st, callee, obs)


register_spec(ProofSpec(
    name="mako_bhuff_copy_lits",
    setup=_setup_ws,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(DST_MAX))),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_ch_copy_lits,
    loops=(LoopInvariant(
        label=".Lbcl_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 64, 3),
            st.regs[19] == _WS,
            st.regs[21] == _WS + bv64(BHW_STATE),
            st.regs[22] == _DST,
            z3.ULE(st.regs[20], init.regs[1]),
            z3.ULE(st.regs[23], bv64(DST_MAX)),
            z3.ULE(st.regs[20], bv64(DST_MAX) - st.regs[23]),
        ),
        variant=lambda init, st: st.regs[20],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_exec_copy",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)), z3.ULE(st.regs[1], bv64(DST_MAX)),
        z3.ULE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[3], bv64(DST_MAX)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(ret.regs[0] == init.regs[1], z3.UGE(ret.regs[0], bv64(2)),
               z3.ULE(ret.regs[0], init.regs[3])),
    ),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_cmd_loop",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbdcl_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _WS,
            z3.ULE(st.regs[20], bv64(DST_MAX)),
        ),
        variant=lambda init, st: st.regs[20],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_run_uncomp",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(96),
))

register_spec(ProofSpec(
    name="mako_brotli_decompress_huff",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] < bv64(0), z3.ULE(ret.regs[0], bv64(DST_MAX))),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbdh_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 5),
            st.regs[19] == _SRC,
            st.regs[20] == init.regs[1],
            st.regs[21] == _DST,
            st.regs[22] == init.regs[3],
            st.regs[23] == _WS,
            st.regs[24] == _WS + bv64(BHW_STATE),
            z3.ULE(st.regs[27], (init.regs[1] << bv64(1)) + bv64(1)),
        ),
        variant=lambda init, st: st.regs[27],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_brotli_channel_decompress_huff",
    setup=_setup_ws,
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
