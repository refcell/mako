"""Formal verification specs for src/batcher/compress/brotli_lz77_enc.S.

Proves memory safety, AAPCS64 preservation, strict loop termination, and bounded
outputs across all 13 LZ77 hash-table matcher, compacted 704-symbol IC Huffman
tree builder, and RLE-17 prefix code serializer functions.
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

BHUFF_WS_SIZE = 65536
BHUFF_LIT_SYMS = 256
BHUFF_IC_SYMS = 704
BHUFF_CL_SYMS = 18
BHUFF_MAX_CHUNK = 32768
BHUFF_MAX_MATCH = 2117
DYNENC_WS_SIZE = 11008

BHE_HT = 0
BHE_DYNWS = 32768
BHE_LIT_FREQ = 43776
BHE_IC_FREQ = 44800
BHE_LIT_LENS = 47872
BHE_LIT_CODES = 48128
BHE_IC_LENS = 48640
BHE_IC_CODES = 49344
BHE_COMP_FREQ = 50944
BHE_COMP_SYM = 51968
BHE_COMP_LENS = 52480
BHE_COMP_CODES = 52736
BHE_CL_FREQ = 53248
BHE_CL_LENS = 53328
BHE_CL_CODES = 53360
BHE_TOK_SYM = 53408
BHE_TOK_EXT = 54128

SRC_MAX = 262144
_SRC = bv64(0x10000000)
_WS = bv64(0x40000000)
_LENS = bv64(0x50000000)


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
        z3.Array(f"blzmem_{st.steps}", BV64, BV8),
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
        MemRegion("ws", _WS, bv64(BHUFF_WS_SIZE), writable=True),
    ])


def _setup_lens(st: SymState) -> None:
    st.regions.append(MemRegion("lens", _LENS, bv64(BHUFF_IC_SYMS), writable=False))


def _make_handler(frame_size: int):
    def handler(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
        tag = f"{callee}_{st.steps}"
        if callee == "mako_batcher_load_u8":
            _chk(st, st.regs[0] + st.regs[1], bv64(1), False, obs, tag)
            ptr = z3.simplify(st.regs[0])
            clobber_caller_saved(st, tag)
            if ptr == z3.simplify(_WS + bv64(BHE_CL_LENS)):
                v = _u64(tag + "_cl")
                st.path_conds.append(z3.ULE(v, bv64(5)))
                st.regs[0] = v
            elif ptr == z3.simplify(_WS + bv64(BHE_TOK_SYM)):
                v = _u64(tag + "_ts")
                st.path_conds.append(z3.ULT(v, bv64(BHUFF_CL_SYMS)))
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
        if callee == "mako_dynenc_store_u16":
            _chk(st, st.regs[0] + st.regs[1], bv64(2), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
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
        if callee == "mako_dynenc_bitrev":
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(48, z3.BitVec(tag + "_br", 16))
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
        if callee == "mako_bhuff_lz_hash":
            _chk(st, st.regs[0] + st.regs[1], bv64(3), False, obs, tag, "src")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(50, z3.BitVec(tag + "_h", 14))
            return True
        if callee == "mako_bhuff_match_len":
            ml_max = st.regs[3]
            _chk(st, st.regs[0] + st.regs[1], ml_max, False, obs, tag + "_1", "src")
            _chk(st, st.regs[0] + st.regs[2], ml_max, False, obs, tag + "_2", "src")
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_ml")
            st.path_conds.append(z3.ULE(rv, ml_max))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_fill_balanced_ic":
            _chk(st, st.regs[0], bv64(BHUFF_IC_SYMS), True, obs, tag + "_l", "ws")
            _chk(st, st.regs[1], bv64(BHUFF_IC_SYMS * 2), True, obs, tag + "_c", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_scatter_ic":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_act", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(256)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_find_last_nz":
            alpha = st.regs[1]
            _chk(st, st.regs[0], alpha, False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_lnz")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, alpha)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_count_zero_run":
            pos, lnz = st.regs[1], st.regs[2]
            _chk(st, st.regs[0], lnz + bv64(1), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_zr")
            st.path_conds.append(z3.And(
                z3.ULE(rv, bv64(10)), z3.ULE(rv, (lnz - pos) + bv64(1)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_inc_freq":
            _chk(st, st.regs[0] + (st.regs[1] << bv64(2)), bv64(4), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_cl_order":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_o")
            st.path_conds.append(z3.ULT(rv, bv64(BHUFF_CL_SYMS)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_encode_cl_fixed":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            nb = _u64(tag + "_nb")
            bits = _u64(tag + "_bt")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(nb, bv64(2)), z3.ULE(nb, bv64(4)),
                       z3.ULE(bits, bv64(15)), rv == ((nb << bv64(8)) | bits)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_bw_put":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_nb", z3.Implies(pcond, z3.ULE(st.regs[2], bv64(24)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_tokenize_lens":
            alpha = st.regs[2]
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], alpha, False, obs, tag + "_l", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_nt")
            st.path_conds.append(z3.ULE(rv, alpha))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_emit_cl_hdr":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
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
        return False
    return handler


def _post_lz_hash(init: SymState, ret: SymState) -> z3.BoolRef:
    base = _SRC + init.regs[1]
    b0 = z3.ZeroExt(24, init.mem.load(base, 1))
    b1 = z3.ZeroExt(24, init.mem.load(base + bv64(1), 1))
    b2 = z3.ZeroExt(24, init.mem.load(base + bv64(2), 1))
    v = b0 | (b1 << z3.BitVecVal(8, 32)) | (b2 << z3.BitVecVal(16, 32))
    h = z3.LShR(v * z3.BitVecVal(0x1E35A7BD, 32), z3.BitVecVal(18, 32))
    return z3.And(ret.regs[0] == z3.ZeroExt(32, h), z3.ULT(ret.regs[0], bv64(16384)))


register_spec(ProofSpec(
    name="mako_bhuff_lz_hash",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC, z3.ULE(st.regs[1], bv64(SRC_MAX - 3)),
    ),
    postcond=_post_lz_hash,
))



def _inv_bml16(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _SRC,
        st.regs[1] == init.regs[1],
        st.regs[2] == init.regs[2],
        st.regs[3] == init.regs[3],
        z3.ULE(st.regs[4], st.regs[3]),
        st.regs[7] == _SRC + init.regs[1] + st.regs[4],
        st.regs[8] == _SRC + init.regs[2] + st.regs[4],
        z3.Implies(
            z3.UGT(st.regs[4], bv64(0)),
            init.mem.load(_SRC + init.regs[1], 1)
            == init.mem.load(_SRC + init.regs[2], 1),
        ),
        st.mem.eq_mem(init.mem),
    )


def _inv_bml_tail(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == _SRC,
        st.regs[1] == init.regs[1],
        st.regs[2] == init.regs[2],
        st.regs[3] == init.regs[3],
        z3.ULE(st.regs[4], st.regs[3]),
        z3.Implies(
            z3.UGT(st.regs[4], bv64(0)),
            init.mem.load(_SRC + init.regs[1], 1)
            == init.mem.load(_SRC + init.regs[2], 1),
        ),
        st.mem.eq_mem(init.mem),
    )


def _post_bml(init: SymState, ret: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(ret.regs[0], init.regs[3]),
        z3.Implies(init.regs[3] == bv64(0), ret.regs[0] == bv64(0)),
        z3.Implies(
            z3.And(
                z3.UGT(init.regs[3], bv64(0)),
                init.mem.load(_SRC + init.regs[1], 1)
                != init.mem.load(_SRC + init.regs[2], 1),
            ),
            ret.regs[0] == bv64(0),
        ),
        ret.mem.eq_mem(init.mem),
    )


register_spec(ProofSpec(
    name="mako_bhuff_match_len",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[3], bv64(SRC_MAX)),
        z3.ULE(st.regs[1], bv64(SRC_MAX) - st.regs[3]),
        z3.ULE(st.regs[2], bv64(SRC_MAX) - st.regs[3]),
    ),
    postcond=_post_bml,
    loops=(
        LoopInvariant(
            label=".Lbml_loop16",
            invariant=_inv_bml16,
            variant=lambda init, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=False,
        ),
        LoopInvariant(
            label=".Lbml_tail",
            invariant=_inv_bml_tail,
            variant=lambda init, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=False,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_lz_insert_span",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_CHUNK)),
        z3.ULE(st.regs[1], st.regs[3]),
        z3.ULE(st.regs[2], st.regs[3] - st.regs[1]),
        st.regs[4] == _WS,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lblis_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _SRC,
            st.regs[23] == _WS,
            z3.UGE(init.regs[3], bv64(3)),
            z3.ULE(st.regs[21], init.regs[3] - bv64(2)),
            z3.ULE(st.regs[20], init.regs[3]),
        ),
        variant=lambda init, st: z3.If(
            z3.ULT(st.regs[20], st.regs[21]), st.regs[21] - st.regs[20], bv64(0),
        ),
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_lz_match",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_CHUNK)),
        z3.ULE(st.regs[1], st.regs[2]),
        st.regs[3] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(0),
        z3.And(
            z3.UGE(z3.LShR(ret.regs[0], bv64(32)), bv64(4)),
            z3.ULE(z3.LShR(ret.regs[0], bv64(32)), init.regs[2] - init.regs[1]),
            z3.ULE(z3.LShR(ret.regs[0], bv64(32)), bv64(BHUFF_MAX_MATCH)),
            z3.UGE(ret.regs[0] & bv64(0xFFFFFFFF), bv64(1)),
            z3.ULE(ret.regs[0] & bv64(0xFFFFFFFF), init.regs[1]),
        ),
    ),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_fill_balanced_ic",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS + bv64(BHE_IC_LENS),
        st.regs[1] == _WS + bv64(BHE_IC_CODES),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(64),
    loops=(LoopInvariant(
        label=".Lbfbi_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 64, 2),
            st.regs[19] == init.regs[0],
            st.regs[20] == init.regs[1],
            z3.ULE(st.regs[21], bv64(BHUFF_IC_SYMS)),
        ),
        variant=lambda init, st: bv64(BHUFF_IC_SYMS) - st.regs[21],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_build_small_tree",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BHUFF_LIT_SYMS)),
        st.regs[2] == bv64(15),
        z3.UGE(st.regs[0], _WS),
        z3.ULE(st.regs[0] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[1] * bv64(4)),
        z3.UGE(st.regs[3], _WS),
        z3.ULE(st.regs[3] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[1]),
        z3.UGE(st.regs[4], _WS),
        z3.ULE(st.regs[4] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[1] * bv64(2)),
        st.regs[5] == _WS + bv64(BHE_DYNWS),
    ),
    postcond=lambda init, ret: z3.And(
        z3.UGE(z3.LShR(ret.regs[0], bv64(32)), bv64(1)),
        z3.ULE(z3.LShR(ret.regs[0], bv64(32)), init.regs[1]),
        z3.ULT(ret.regs[0] & bv64(0xFFFFFFFF), init.regs[1]),
    ),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbbst_cnt",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 5),
            st.regs[19] == init.regs[0],
            st.regs[20] == init.regs[1],
            st.regs[21] == init.regs[2],
            st.regs[22] == init.regs[3],
            st.regs[23] == init.regs[4],
            st.regs[24] == init.regs[5],
            z3.ULE(st.regs[25], st.regs[20]),
            z3.ULE(st.regs[26], st.regs[25]),
            z3.ULT(st.regs[27], st.regs[20]),
        ),
        variant=lambda init, st: st.regs[20] - st.regs[25],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_scatter_ic",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(256)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbsic_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            z3.ULE(st.regs[21], st.regs[20]),
        ),
        variant=lambda init, st: st.regs[20] - st.regs[21],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_build_ic_tree",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        z3.UGE(z3.LShR(ret.regs[0], bv64(32)), bv64(1)),
        z3.ULE(z3.LShR(ret.regs[0], bv64(32)), bv64(BHUFF_IC_SYMS)),
        z3.ULT(ret.regs[0] & bv64(0xFFFFFFFF), bv64(BHUFF_IC_SYMS)),
    ),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbbic_scan",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _WS,
            z3.ULE(st.regs[20], bv64(BHUFF_IC_SYMS)),
            z3.ULE(st.regs[21], st.regs[20]),
            z3.ULT(st.regs[22], bv64(BHUFF_IC_SYMS)),
        ),
        variant=lambda init, st: bv64(BHUFF_IC_SYMS) - st.regs[20],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_count_zero_run",
    setup=_setup_lens,
    precond=lambda st: z3.And(
        st.regs[0] == _LENS,
        z3.ULT(st.regs[2], bv64(BHUFF_IC_SYMS)),
        z3.ULE(st.regs[1], st.regs[2]),
    ),
    postcond=lambda init, ret: z3.And(
        z3.ULE(ret.regs[0], bv64(10)),
        z3.ULE(ret.regs[0], (init.regs[2] - init.regs[1]) + bv64(1)),
    ),
    loops=(LoopInvariant(
        label=".Lbczr_loop",
        invariant=lambda init, st: z3.And(
            st.regs[0] == _LENS,
            st.regs[1] == init.regs[1],
            st.regs[2] == init.regs[2],
            z3.ULE(st.regs[3], bv64(10)),
            z3.ULE(st.regs[3], (init.regs[2] - init.regs[1]) + bv64(1)),
        ),
        variant=lambda init, st: bv64(10) - st.regs[3],
        havoc_regs=(3, 4, 5),
        havoc_mem=False,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_find_last_nz",
    setup=_setup_lens,
    precond=lambda st: z3.And(
        st.regs[0] == _LENS,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BHUFF_IC_SYMS)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(-1 & ((1 << 64) - 1)),
        z3.ULT(ret.regs[0], init.regs[1]),
    ),
    loops=(LoopInvariant(
        label=".Lbflnz_loop",
        invariant=lambda init, st: z3.And(
            st.regs[0] == _LENS,
            st.regs[1] == init.regs[1],
            z3.ULE(st.regs[2], st.regs[1]),
            z3.Or(
                st.regs[3] == bv64(-1 & ((1 << 64) - 1)),
                z3.ULT(st.regs[3], st.regs[2]),
            ),
        ),
        variant=lambda init, st: st.regs[1] - st.regs[2],
        havoc_regs=(2, 3, 4),
        havoc_mem=False,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_tokenize_lens",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[1], _WS),
        z3.ULE(st.regs[1] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[2]),
    ),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], init.regs[2]),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbtl_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 5),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            st.regs[21] == init.regs[2],
            z3.ULT(st.regs[23], st.regs[21]),
            z3.ULE(st.regs[22], st.regs[23] + bv64(1)),
            z3.ULE(st.regs[24], st.regs[22]),
            z3.ULE(st.regs[25], bv64(1)),
        ),
        variant=lambda init, st: (st.regs[23] + bv64(1)) - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_cl_hdr",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbech_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _WS,
            st.regs[20] == _WS + bv64(BHE_CL_LENS),
            z3.ULE(st.regs[21], bv64(BHUFF_CL_SYMS)),
        ),
        variant=lambda init, st: bv64(BHUFF_CL_SYMS) - st.regs[21],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_emit_prefix",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[1], _WS),
        z3.ULE(st.regs[1] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[2]),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(10)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbep_tok",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 3),
            st.regs[19] == _WS,
            z3.ULE(st.regs[22], bv64(BHUFF_IC_SYMS)),
            z3.ULE(st.regs[23], st.regs[22]),
        ),
        variant=lambda init, st: st.regs[22] - st.regs[23],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))
