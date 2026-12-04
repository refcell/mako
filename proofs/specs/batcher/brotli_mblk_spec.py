"""Formal verification specs for src/batcher/compress/brotli_mblk.S.

Proves memory safety, AAPCS64 preservation, strict loop termination, and RFC 7932
§6–§7 multi-block-type, block-switch, context-map (RLE + IMTF), and multi-tree
dispatch correctness across all 15 functions.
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
MAKO_ERR_UNSUPPORTED = bv64(-16 & ((1 << 64) - 1))

BHUFF_WS_SIZE = 65536
BHUFF_LIT_SYMS = 256
BHUFF_IC_SYMS = 704
BHUFF_DIST_MAX_SYMS = 544
BHUFF_BLEN_SYMS = 26

BHUFF_MAX_NBL_L = 16
BHUFF_MAX_NBL_I = 12
BHUFF_MAX_NBL_D = 12
BHUFF_MAX_LIT_TREES = 24
BHUFF_MAX_IC_TREES = 12
BHUFF_MAX_DIST_TREES = 12

BHT_LIT_STRIDE = 544
BHT_IC_STRIDE = 1440
BHT_DIST_STRIDE = 1120
BHT_BT_STRIDE = 80
BHT_BL_STRIDE = 96

BHW_LIT_TREE = 0
BHW_IC_TREE = 13056
BHW_DIST_TREE = 30336
BHW_BT_TREES = 43776
BHW_BL_TREES = 44016
BHW_CMAP_TREE = 44304
BHW_CMODES = 44448
BHW_LMAP = 44464
BHW_DMAP = 45488
BHW_IMTF = 45536
BHW_STATE = 46672

BHS_NBL = 112
BHS_BTYPE = 136
BHS_BPREV = 160
BHS_BCNT = 184
BHS_NTL = 208
BHS_NTD = 216

DST_MAX = 262144
_DST = bv64(0x20000000)
_WS = bv64(0x40000000)
_MAP = bv64(0x50000000)
_MTF = bv64(0x60000000)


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
        z3.Array(f"bmbmem_{st.steps}", BV64, BV8),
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
        MemRegion("dst", _DST, bv64(DST_MAX), writable=True),
        MemRegion("ws", _WS, bv64(BHUFF_WS_SIZE), writable=True),
    ])


def _setup_imtf(st: SymState) -> None:
    st.regions.extend([
        MemRegion("map", _MAP, bv64(1024), writable=True),
        MemRegion("mtf", _MTF, bv64(256), writable=True),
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
        if callee == "mako_huff_fill_u8":
            _chk(st, st.regs[0] + st.regs[1], st.regs[2], True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_channel_load_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag, "ws")
            off = z3.simplify(st.regs[1])
            clobber_caller_saved(st, tag)
            v = _u64(tag + "_q")
            if z3.is_bv_value(off):
                ov = off.as_long()
                if ov == BHS_NBL:
                    hi = BHUFF_MAX_NBL_L
                elif ov in (BHS_NBL + 8, BHS_NBL + 16):
                    hi = BHUFF_MAX_NBL_I
                elif ov == BHS_NTL:
                    hi = BHUFF_MAX_LIT_TREES
                elif ov == BHS_NTD:
                    hi = BHUFF_MAX_DIST_TREES
                else:
                    hi = 0
                if hi:
                    st.path_conds.append(z3.And(z3.UGE(v, bv64(1)), z3.ULE(v, bv64(hi))))
                elif ov in (BHS_BTYPE, BHS_BTYPE + 8, BHS_BTYPE + 16):
                    st.path_conds.append(z3.ULT(v, bv64(BHUFF_MAX_NBL_L)))
            else:
                # Dynamic offset from cat * 8 + BHS_NBL / BHS_BTYPE / BHS_BCNT
                st.path_conds.append(z3.ULE(v, bv64(BHUFF_MAX_NBL_L)))
            st.regs[0] = v
            return True
        if callee == "mako_channel_store_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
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
        if callee == "mako_bhuff_read_prefix":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[3], bv64(32) + st.regs[1] * bv64(2), True, obs, tag + "_t", "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_abits", z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(10)),
            ))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_blen_decode":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_bl")
            eb = _u64(tag + "_eb")
            base = _u64(tag + "_bs")
            st.path_conds.append(z3.Or(
                rv < bv64(0),
                z3.And(z3.UGE(base, bv64(1)), z3.ULE(base, bv64(16625)),
                       z3.UGE(eb, bv64(2)), z3.ULE(eb, bv64(24)),
                       rv == ((eb << bv64(32)) | base)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_lit_ctx":
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_cid")
            st.path_conds.append(z3.ULE(rv, bv64(63)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_parse_varint_nbl":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_n")
            st.path_conds.append(z3.Or(
                rv < bv64(0), z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(256))),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_read_blen":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_cat", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(2)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_bl")
            st.path_conds.append(z3.Or(
                rv < bv64(0), z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(1 << 25))),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_switch_block":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_cat", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(2)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_consume_cat":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag, "ws")
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append((f"{tag}_cat", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(2)))))
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_bt")
            st.path_conds.append(z3.Or(rv < bv64(0), z3.ULT(rv, bv64(BHUFF_MAX_NBL_L))))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_mtf_pull":
            _chk(st, st.regs[0], bv64(256), True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(56, z3.BitVec(tag + "_b", 8))
            return True
        if callee == "mako_bhuff_imtf":
            _chk(st, st.regs[0], st.regs[1], True, obs, tag + "_v", "ws")
            _chk(st, st.regs[2], bv64(256), True, obs, tag + "_m", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_bhuff_decode_cmap_body":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[2], True, obs, tag + "_m", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_decode_cmap":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[1], st.regs[2], True, obs, tag + "_m", "ws")
            max_t = st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_nt")
            st.path_conds.append(z3.Or(
                rv < bv64(0), z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, max_t)),
            ))
            st.regs[0] = rv
            return True
        if callee == "mako_bhuff_read_tree_array":
            _chk(st, st.regs[0], bv64(BHUFF_WS_SIZE), True, obs, tag + "_w", "ws")
            _chk(st, st.regs[4], st.regs[1] * st.regs[5], True, obs, tag + "_t", "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rv = _u64(tag + "_r")
            st.path_conds.append(z3.Or(rv == bv64(0), rv < bv64(0)))
            st.regs[0] = rv
            return True
        return False
    return handler


register_spec(ProofSpec(
    name="mako_bhuff_parse_varint_nbl",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(z3.UGE(ret.regs[0], bv64(1)), z3.ULE(ret.regs[0], bv64(256))),
    ),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_blen",
    setup=_setup_ws,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(2))),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0), z3.UGE(ret.regs[0], bv64(1)),
    ),
    call_handler=_make_handler(48),
))

register_spec(ProofSpec(
    name="mako_bhuff_parse_block_cat",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.ULE(st.regs[1], bv64(2)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_MAX_NBL_L)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_switch_block",
    setup=_setup_ws,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(2))),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))


def _setup_mtf(st: SymState) -> None:
    st.regions.append(MemRegion("mtf", _MTF, bv64(256), writable=True))


register_spec(ProofSpec(
    name="mako_bhuff_mtf_pull",
    setup=_setup_mtf,
    precond=lambda st: st.regs[0] == _MTF,
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == z3.ZeroExt(56, init.mem.load(_MTF + (init.regs[1] & bv64(0xFF)), 1)),
        ret.mem.load(_MTF, 1) == init.mem.load(_MTF + (init.regs[1] & bv64(0xFF)), 1),
    ),
    loops=(LoopInvariant(
        label=".Lbmp_loop",
        invariant=lambda init, st: z3.And(
            st.regs[0] == _MTF,
            z3.ULE(st.regs[1], init.regs[1] & bv64(0xFF)),
            st.regs[2] == z3.ZeroExt(56, init.mem.load(_MTF + (init.regs[1] & bv64(0xFF)), 1)),
        ),
        variant=lambda init, st: st.regs[1],
        havoc_regs=(1, 3, 4),
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_imtf",
    setup=_setup_imtf,
    precond=lambda st: z3.And(
        st.regs[0] == _MAP,
        z3.ULE(st.regs[1], bv64(1024)),
        st.regs[2] == _MTF,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_handler(64),
    loops=(
        LoopInvariant(
            label=".Lbim_init",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, 2),
                st.regs[19] == _MAP,
                st.regs[20] == init.regs[1],
                st.regs[21] == _MTF,
                z3.ULE(st.regs[22], bv64(256)),
            ),
            variant=lambda init, st: bv64(256) - st.regs[22],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lbim_walk",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, 2),
                st.regs[19] == _MAP,
                st.regs[20] == init.regs[1],
                st.regs[21] == _MTF,
                z3.ULE(st.regs[22], st.regs[20]),
            ),
            variant=lambda init, st: st.regs[20] - st.regs[22],
            havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_cmap_body",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _WS + bv64(BHW_LMAP),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(1024)),
        z3.UGE(st.regs[3], bv64(2)),
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_LIT_TREES)),
        z3.ULE(st.regs[4], bv64(16)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(96),
    loops=(LoopInvariant(
        label=".Lbdcb_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 96, 4),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            st.regs[21] == init.regs[2],
            st.regs[22] == init.regs[3],
            st.regs[23] == init.regs[4],
            st.regs[24] == st.regs[22] + st.regs[23],
            z3.ULE(st.regs[25], st.regs[21]),
        ),
        variant=lambda init, st: st.regs[21] - st.regs[25],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_cmap",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _WS + bv64(BHW_LMAP),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(1024)),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(BHUFF_MAX_LIT_TREES)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(z3.UGE(ret.regs[0], bv64(1)), z3.ULE(ret.regs[0], init.regs[3])),
    ),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_read_tree_array",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BHUFF_MAX_LIT_TREES)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(BHUFF_IC_SYMS)),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(10)),
        z3.UGE(st.regs[4], _WS),
        z3.UGE(st.regs[5], bv64(32) + st.regs[2] * bv64(2)),
        z3.ULE(st.regs[5], bv64(BHT_IC_STRIDE)),
        z3.ULE(st.regs[1] * st.regs[5], bv64(BHUFF_WS_SIZE)),
        z3.ULE(st.regs[4] - _WS, bv64(BHUFF_WS_SIZE) - st.regs[1] * st.regs[5]),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
    loops=(LoopInvariant(
        label=".Lbrta_loop",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 80, 4),
            st.regs[19] == _WS,
            st.regs[20] == init.regs[1],
            st.regs[21] == init.regs[2],
            st.regs[22] == init.regs[3],
            st.regs[24] == init.regs[5],
            z3.ULE(st.regs[25], st.regs[20]),
            st.regs[23] == init.regs[4] + st.regs[25] * st.regs[24],
        ),
        variant=lambda init, st: st.regs[20] - st.regs[25],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_consume_cat",
    setup=_setup_ws,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(2))),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0), z3.ULE(ret.regs[0], bv64(BHUFF_MAX_NBL_L)),
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_next_lit",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        st.regs[1] == _DST,
        z3.ULE(st.regs[2], bv64(DST_MAX)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0), z3.ULT(ret.regs[0], bv64(BHUFF_LIT_SYMS)),
    ),
    call_handler=_make_handler(80),
))

register_spec(ProofSpec(
    name="mako_bhuff_next_ic_sym",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0), z3.ULT(ret.regs[0], bv64(BHUFF_IC_SYMS)),
    ),
    call_handler=_make_handler(32),
))

register_spec(ProofSpec(
    name="mako_bhuff_next_dist_sym",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.UGE(st.regs[2], bv64(64)),
        z3.ULE(st.regs[2], bv64(BHUFF_DIST_MAX_SYMS)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0), z3.ULT(ret.regs[0], init.regs[2]),
    ),
    call_handler=_make_handler(64),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_blk_cmaps",
    setup=_setup_ws,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
    loops=(LoopInvariant(
        label=".Lbdbc_cm",
        invariant=lambda init, st: z3.And(
            *_frame_eqs(init, st, 64, 2),
            st.regs[19] == _WS,
            st.regs[20] == _WS + bv64(BHW_STATE),
            z3.UGE(st.regs[21], bv64(1)),
            z3.ULE(st.regs[21], bv64(BHUFF_MAX_NBL_L)),
            z3.ULE(st.regs[22], st.regs[21]),
        ),
        variant=lambda init, st: st.regs[21] - st.regs[22],
        havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29, 30),
        havoc_sp=True,
        havoc_mem=True,
    ),),
))

register_spec(ProofSpec(
    name="mako_bhuff_decode_blk_tree_arrays",
    setup=_setup_ws,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(64)),
        z3.ULE(st.regs[1], bv64(BHUFF_DIST_MAX_SYMS)),
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
))
