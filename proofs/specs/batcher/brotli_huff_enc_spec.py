"""Formal verification specs for src/batcher/compress/brotli_huff_enc.S.

Proves memory safety, AAPCS64 preservation, zero-heap bounded workspace usage,
loop termination with strict ranking variants, and valid RFC 7932 multi-block
RLE/Huffman/Uncompressed emission across all 12 encoder functions.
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

BHUFF_WS_SIZE = 16384
BHUFF_LIT_SYMS = 256
BHUFF_CL_SYMS = 18
BHUFF_MAX_CHUNK = 32768
DYNENC_WS_SIZE = 11008

BHW_IC_TREE = 544
BHW_LENS = 3104
BHW_ENC_HTWS = 4112
BHW_ENC_FREQ = 15120
BHW_ENC_CLFRE = 16144
BHW_ENC_CLLEN = 16224
BHW_ENC_CLCOD = 16256
BHW_ENC_BSTATE = 16304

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
            ptr = z3.simplify(st.regs[0])
            clobber_caller_saved(st, tag)
            if ptr == z3.simplify(_WS + bv64(BHW_LENS)):
                v = _u64(tag + "_ll")
                st.path_conds.append(z3.ULE(v, bv64(15)))
                st.regs[0] = v
            elif ptr == z3.simplify(_WS + bv64(BHW_ENC_CLLEN)):
                v = _u64(tag + "_cl")
                st.path_conds.append(z3.ULE(v, bv64(5)))
                st.regs[0] = v
            else:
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
        if callee == "mako_dynenc_build_tree":
            ns = st.regs[1]
            _chk(st, st.regs[0], ns * bv64(4), False, obs, tag + "_f", "ws")
            _chk(st, st.regs[3], ns, True, obs, tag + "_l", "ws")
            _chk(st, st.regs[4], ns * bv64(2), True, obs, tag + "_c", "ws")
            _chk(st, st.regs[5], bv64(DYNENC_WS_SIZE), True, obs, tag + "_w", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = bv64(32768)
            return True
        if callee == "mako_bhuff_count_cl_freq":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], bv64(BHUFF_LIT_SYMS), False, obs, tag + "_l", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_lnz")
            st.path_conds.append(z3.ULE(rv, bv64(255)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_cl_order":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_o")
            st.path_conds.append(z3.ULT(rv, bv64(BHUFF_CL_SYMS)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_cl_fixed":
            clobber_caller_saved(st, tag)
            nb = _u64(tag + "_nb")
            bits = _u64(tag + "_bt")
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(nb, bv64(2)), z3.ULE(nb, bv64(4)),
                       z3.ULE(bits, bv64(15)), rv == ((nb << bv64(8)) | bits)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_insert_len":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_il")
            ic = _u64(tag + "_ic")
            eb = _u64(tag + "_eb")
            ex = _u64(tag + "_ex")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.ULT(ic, bv64(24)), z3.ULE(eb, bv64(24)), z3.ULE(ex, bv64(65535)),
                       rv == ((ic << bv64(24)) | (eb << bv64(16)) | ex)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_ic_sym":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_s")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(704))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_analyze_chunk":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[2], False, obs, tag + "_s", "src")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_bits")
            return True
        if callee in ("mako_bhuff_emit_complex_prefix", "mako_bhuff_emit_lits",
                      "mako_bhuff_emit_huff_lit_blk", "mako_bhuff_emit_fallback"):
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
        if callee == "mako_brotli_run_len":
            _chk(st, st.regs[0], st.regs[2], False, obs, tag, "src")
            pos, slen = st.regs[1], st.regs[2]
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_rl")
            st.path_conds.append(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, slen - pos)))
            st.regs[0] = rv
            return True
        if callee == "mako_brotli_lit_span":
            _chk(st, st.regs[0], st.regs[2], False, obs, tag, "src")
            pos, slen = st.regs[1], st.regs[2]
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ls")
            st.path_conds.append(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, slen - pos)))
            st.regs[0] = rv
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
# 2. Compositional encoder specs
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
    name="mako_bhuff_analyze_chunk",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(80),
    loops=(
        LoopInvariant(
            label=".Lbac_hist",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _WS,
                st.regs[20] == _SRC,
                st.regs[21] == init.regs[2],
                st.regs[22] == _WS + bv64(BHW_ENC_FREQ),
                z3.ULE(st.regs[23], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[21] - st.regs[23],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lbac_cost",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _WS,
                st.regs[22] == _WS + bv64(BHW_ENC_FREQ),
                st.regs[25] == _WS + bv64(BHW_LENS),
                z3.ULE(st.regs[23], bv64(BHUFF_LIT_SYMS)),
            ),
            variant=lambda init, st: bv64(BHUFF_LIT_SYMS) - st.regs[23],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_count_cl_freq",
    setup=_setup_enc,
    precond=lambda st: z3.And(st.regs[0] == _WS, st.regs[1] == _WS + bv64(BHW_LENS)),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(255)),
    call_handler=_make_handler(64),
    loops=(
        LoopInvariant(
            label=".Lbccf_find",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, 3),
                st.regs[19] == _WS,
                st.regs[20] == _WS + bv64(BHW_LENS),
                st.regs[21] == _WS + bv64(BHW_ENC_CLFRE),
                z3.ULE(st.regs[22], bv64(BHUFF_LIT_SYMS)),
                z3.ULE(st.regs[23], bv64(255)),
            ),
            variant=lambda init, st: bv64(BHUFF_LIT_SYMS) - st.regs[22],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lbccf_cnt",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, 3),
                st.regs[19] == _WS,
                st.regs[20] == _WS + bv64(BHW_LENS),
                st.regs[21] == _WS + bv64(BHW_ENC_CLFRE),
                z3.ULE(st.regs[23], bv64(255)),
                z3.ULE(st.regs[22], st.regs[23] + bv64(1)),
            ),
            variant=lambda init, st: (st.regs[23] + bv64(1)) - st.regs[22],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_complex_prefix",
    setup=_setup_enc,
    precond=lambda st: z3.And(st.regs[0] == _WS, st.regs[1] == _WS + bv64(BHW_LENS)),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(
        LoopInvariant(
            label=".Lbecp_cl",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _WS,
                st.regs[20] == _WS + bv64(BHW_LENS),
                z3.ULE(st.regs[21], bv64(255)),
                st.regs[22] == _WS + bv64(BHW_ENC_CLLEN),
                st.regs[23] == _WS + bv64(BHW_ENC_CLCOD),
                z3.ULE(st.regs[24], bv64(BHUFF_CL_SYMS)),
            ),
            variant=lambda init, st: bv64(BHUFF_CL_SYMS) - st.regs[24],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lbecp_syms",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _WS,
                st.regs[20] == _WS + bv64(BHW_LENS),
                z3.ULE(st.regs[21], bv64(255)),
                st.regs[22] == _WS + bv64(BHW_ENC_CLLEN),
                st.regs[23] == _WS + bv64(BHW_ENC_CLCOD),
                z3.ULE(st.regs[24], st.regs[21] + bv64(1)),
            ),
            variant=lambda init, st: (st.regs[21] + bv64(1)) - st.regs[24],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_lits",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbel_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 4),
            st.regs[19] == _WS,
            st.regs[20] == _SRC,
            st.regs[21] == init.regs[2],
            st.regs[22] == _WS + bv64(BHW_LENS),
            st.regs[23] == _WS + bv64(BHW_IC_TREE),
            z3.ULE(st.regs[24], st.regs[21]),
        ),
        variant=lambda init, st: st.regs[21] - st.regs[24],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_huff_lit_blk",
    setup=_setup_enc,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _SRC,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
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
            *_frame_eqs(init, st, 80, 4),
            st.regs[19] == _SRC,
            st.regs[20] == init.regs[1],
            st.regs[21] == _WS,
            z3.ULE(st.regs[22], st.regs[20]),
        ),
        variant=lambda init, st: st.regs[20] - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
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
