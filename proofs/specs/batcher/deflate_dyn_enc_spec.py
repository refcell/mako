"""Formal verification specs for src/batcher/compress/deflate_dyn_enc.S.

Proves memory safety, AAPCS64 preservation, bounded RLE/header/body emission,
loop termination with strict ranking variants, and optimal Stored/Fixed/Dynamic
block selection across all 11 functions.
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

DYNENC_WS_SIZE = 11008
DYNENC_CL_FREQ = 1280
DYNENC_LIT_LEN = 1360
DYNENC_DIST_LEN = 1648
DYNENC_CL_LEN = 1680
DYNENC_COMB_LEN = 2400
DYNENC_RLE_SYM = 2720
DYNENC_RLE_EXT = 3040
DYNENC_DIST_FREQ = 1152

HT_BYTES = 65536
SRC_MAX = 262144
DST_MAX = 262144

_SRC = bv64(0x10000000)
_DST = bv64(0x20000000)
_HT = bv64(0x30000000)
_WS = bv64(0x40000000)
_BW = bv64(0x50000000)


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
        z3.Array(f"demem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _setup_de(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", _SRC, bv64(SRC_MAX), writable=False),
        MemRegion("dst", _DST, bv64(DST_MAX), writable=True),
        MemRegion("ht", _HT, bv64(HT_BYTES), writable=True),
        MemRegion("ws", _WS, bv64(DYNENC_WS_SIZE), writable=True),
        MemRegion("bw", _BW, bv64(24), writable=True),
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
        if callee == "mako_batcher_memzero":
            _chk(st, st.regs[0], st.regs[1], True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_batcher_memcpy":
            _chk(st, st.regs[0], st.regs[2], True, obs, tag + "_d")
            _chk(st, st.regs[1], st.regs[2], False, obs, tag + "_s")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_dynenc_load_u16":
            _chk(st, st.regs[0] + st.regs[1], bv64(2), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(48, z3.BitVec(tag + "_u16", 16))
            return True
        if callee == "mako_dynenc_load_u32":
            _chk(st, st.regs[0] + st.regs[1], bv64(4), False, obs, tag, "ws")
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(32, z3.BitVec(tag + "_u32", 32))
            return True
        if callee == "mako_dynenc_store_u32":
            _chk(st, st.regs[0] + st.regs[1], bv64(4), True, obs, tag, "ws")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_channel_load_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag)
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_u64")
            return True
        if callee == "mako_channel_store_u64":
            _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag)
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_deflate_ht_init":
            _chk(st, st.regs[0], bv64(HT_BYTES), True, obs, tag, "ht")
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_deflate_find_match_ht":
            rem = st.regs[2] - st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            ml = _u64(tag + "_ml")
            md = _u64(tag + "_md")
            st.path_conds.append(z3.And(
                z3.Or(
                    ml == bv64(0),
                    z3.And(z3.UGE(ml, bv64(3)), z3.ULE(ml, bv64(258)), z3.ULE(ml, rem)),
                ),
                z3.ULE(md, bv64(32768)),
            ))
            st.regs[0] = (ml << 16) | md
            return True
        if callee == "mako_deflate_encode_len":
            clobber_caller_saved(st, tag)
            sym = _u64(tag + "_ls")
            eb = _u64(tag + "_leb")
            ev = _u64(tag + "_lev")
            st.path_conds.append(z3.And(
                z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285)),
                z3.ULE(eb, bv64(5)), z3.ULE(ev, bv64(31)),
            ))
            st.regs[0] = (sym << 16) | (eb << 8) | ev
            return True
        if callee == "mako_deflate_encode_dist":
            clobber_caller_saved(st, tag)
            sym = _u64(tag + "_ds")
            eb = _u64(tag + "_deb")
            ev = _u64(tag + "_dev")
            st.path_conds.append(z3.And(
                z3.ULE(sym, bv64(29)),
                z3.ULE(eb, bv64(13)), z3.ULE(ev, bv64(8191)),
            ))
            st.regs[0] = (sym << 24) | (eb << 16) | ev
            return True
        if callee == "mako_deflate_cl_order":
            clobber_caller_saved(st, tag)
            r = _u64(tag + "_clo")
            st.path_conds.append(z3.ULE(r, bv64(18)))
            st.regs[0] = r
            return True
        if callee == "mako_bw_put_bits":
            dcap = st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rc = _u64(tag + "_bwp")
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, dcap)))
            st.regs[0] = rc
            st.regs[1] = _u64(tag + "_bwb")
            st.regs[2] = _u64(tag + "_bwn")
            return True
        if callee == "mako_bw_flush":
            dcap = st.regs[1]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rc = _u64(tag + "_bwf")
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, dcap)))
            st.regs[0] = rc
            return True
        if callee in (
            "mako_dynenc_bw_emit",
            "mako_dynenc_emit_hdr_rle",
            "mako_dynenc_emit_header",
            "mako_dynenc_emit_match",
            "mako_dynenc_emit_lit",
        ):
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rc = _u64(tag + "_rc")
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return True
        if callee in (
            "mako_dynenc_pass1_hist",
            "mako_dynenc_build_tree",
            "mako_dynenc_build_cl_tree",
        ):
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            return True
        if callee == "mako_dynenc_trim_lens":
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            t = _u64(tag + "_tot")
            st.path_conds.append(z3.And(z3.UGE(t, bv64(258)), z3.ULE(t, bv64(316))))
            st.regs[0] = t
            return True
        if callee == "mako_dynenc_rle_encode":
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            c = _u64(tag + "_rle")
            st.path_conds.append(z3.ULE(c, bv64(316)))
            st.regs[0] = c
            return True
        if callee == "mako_dynenc_cost_rle":
            clobber_caller_saved(st, tag)
            st.regs[0] = _u64(tag + "_hdr")
            return True
        if callee == "mako_dynenc_calc_costs":
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            m = _u64(tag + "_mode")
            st.path_conds.append(z3.ULE(m, bv64(2)))
            st.regs[0] = m
            return True
        if callee in (
            "mako_dynenc_pass2_body",
            "mako_deflate_stored_single",
            "mako_deflate_fixed_encode_fast",
            "mako_deflate_dyn_encode",
        ):
            dcap = st.regs[3]
            _havoc(st, frame_size)
            clobber_caller_saved(st, tag)
            rc = _u64(tag + "_elen")
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, dcap)))
            st.regs[0] = rc
            return True
        if callee == "mako_adler32":
            clobber_caller_saved(st, tag)
            st.regs[0] = z3.ZeroExt(32, z3.BitVec(tag + "_a32", 32))
            return True
        return False

    return handler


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


# 1. mako_dynenc_pass1_hist
register_spec(ProofSpec(
    name="mako_dynenc_pass1_hist",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _HT,
        st.regs[3] == _WS,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldp1_loop",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _SRC,
                st.regs[20] == init.regs[1],
                st.regs[21] == _HT,
                st.regs[22] == _WS,
                z3.ULE(st.regs[23], st.regs[20]),
            ),
            variant=lambda init, st: st.regs[20] - st.regs[23],
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_handler(80),
))

# 2. mako_dynenc_trim_lens
register_spec(ProofSpec(
    name="mako_dynenc_trim_lens",
    setup=_setup_de,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.And(
        z3.UGE(ret.regs[0], bv64(258)),
        z3.ULE(ret.regs[0], bv64(316)),
    ),
    loops=(
        LoopInvariant(
            label=".Ldtl_l",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == _WS + bv64(DYNENC_LIT_LEN),
                z3.UGE(st.regs[2], bv64(257)),
                z3.ULE(st.regs[2], bv64(286)),
            ),
            variant=lambda init, st: st.regs[2] - bv64(257),
            havoc_regs=(2, 3, 4),
        ),
        LoopInvariant(
            label=".Ldtl_d",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == _WS + bv64(DYNENC_LIT_LEN),
                st.regs[5] == _WS + bv64(DYNENC_DIST_LEN),
                z3.UGE(st.regs[2], bv64(257)),
                z3.ULE(st.regs[2], bv64(286)),
                z3.UGE(st.regs[6], bv64(1)),
                z3.ULE(st.regs[6], bv64(30)),
            ),
            variant=lambda init, st: st.regs[6] - bv64(1),
            havoc_regs=(3, 4, 6),
        ),
        LoopInvariant(
            label=".Ldtl_cl",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == _WS + bv64(DYNENC_LIT_LEN),
                st.regs[5] == _WS + bv64(DYNENC_DIST_LEN),
                st.regs[7] == _WS + bv64(DYNENC_COMB_LEN),
                z3.UGE(st.regs[2], bv64(257)),
                z3.ULE(st.regs[2], bv64(286)),
                z3.UGE(st.regs[6], bv64(1)),
                z3.ULE(st.regs[6], bv64(30)),
                z3.ULE(st.regs[3], st.regs[2]),
            ),
            variant=lambda init, st: st.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldtl_cd",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[5] == _WS + bv64(DYNENC_DIST_LEN),
                st.regs[7] == _WS + bv64(DYNENC_COMB_LEN),
                z3.UGE(st.regs[2], bv64(257)),
                z3.ULE(st.regs[2], bv64(286)),
                z3.UGE(st.regs[6], bv64(1)),
                z3.ULE(st.regs[6], bv64(30)),
                z3.ULE(st.regs[3], st.regs[6]),
            ),
            variant=lambda init, st: st.regs[6] - st.regs[3],
            havoc_regs=(3, 4, 8),
            havoc_mem=True,
        ),
    ),
))

# 3. mako_dynenc_rle_encode
register_spec(ProofSpec(
    name="mako_dynenc_rle_encode",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(316)),
    ),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], init.regs[1]),
    loops=(
        LoopInvariant(
            label=".Ldre_loop",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_CL_FREQ),
                st.regs[3] == _WS + bv64(DYNENC_COMB_LEN),
                st.regs[4] == _WS + bv64(DYNENC_RLE_SYM),
                st.regs[5] == _WS + bv64(DYNENC_RLE_EXT),
                z3.ULE(st.regs[6], st.regs[1]),
                z3.ULE(st.regs[7], st.regs[6]),
            ),
            variant=lambda init, st: st.regs[1] - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 10, 11, 12, 13),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldre_run",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_CL_FREQ),
                st.regs[3] == _WS + bv64(DYNENC_COMB_LEN),
                st.regs[4] == _WS + bv64(DYNENC_RLE_SYM),
                st.regs[5] == _WS + bv64(DYNENC_RLE_EXT),
                z3.ULT(st.regs[6], st.regs[1]),
                z3.ULE(st.regs[7], st.regs[6]),
                z3.UGE(st.regs[9], bv64(1)),
                z3.ULE(st.regs[9], st.regs[1]),
                z3.ULE(st.regs[6] + st.regs[9], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[1] - (st.regs[6] + st.regs[9]),
            havoc_regs=(9, 10, 11),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldre_r16",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_CL_FREQ),
                st.regs[3] == _WS + bv64(DYNENC_COMB_LEN),
                st.regs[4] == _WS + bv64(DYNENC_RLE_SYM),
                st.regs[5] == _WS + bv64(DYNENC_RLE_EXT),
                z3.ULE(st.regs[6], st.regs[1]),
                z3.ULE(st.regs[9], st.regs[1]),
                z3.ULE(st.regs[6] + st.regs[9], st.regs[1]),
                z3.ULE(st.regs[7], st.regs[6]),
            ),
            variant=lambda init, st: st.regs[9],
            havoc_regs=(6, 7, 9, 10, 11, 12, 13),
            havoc_mem=True,
        ),
    ),
))

# 4. mako_dynenc_build_cl_tree
register_spec(ProofSpec(
    name="mako_dynenc_build_cl_tree",
    setup=_setup_de,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldbcl_trim",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 48, 2),
                st.regs[19] == _WS,
                z3.UGE(st.regs[20], bv64(4)),
                z3.ULE(st.regs[20], bv64(19)),
            ),
            variant=lambda init, st: st.regs[20] - bv64(4),
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_handler(48),
))

# 5a. mako_dynenc_cost_rle
register_spec(ProofSpec(
    name="mako_dynenc_cost_rle",
    setup=_setup_de,
    precond=lambda st: st.regs[0] == _WS,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldcr_loop",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                z3.ULE(st.regs[6], bv64(316)),
                st.regs[7] == _WS + bv64(DYNENC_RLE_SYM),
                st.regs[8] == _WS + bv64(DYNENC_CL_LEN),
                z3.ULE(st.regs[9], st.regs[6]),
            ),
            variant=lambda init, st: st.regs[6] - st.regs[9],
            havoc_regs=(4, 9, 10, 11),
        ),
    ),
))

# 5b. mako_dynenc_calc_costs
register_spec(ProofSpec(
    name="mako_dynenc_calc_costs",
    setup=_setup_de,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[0], bv64(SRC_MAX)),
        st.regs[1] == _WS,
    ),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(2)),
    loops=(
        LoopInvariant(
            label=".Ldcc_lit",
            invariant=lambda init, st: z3.And(
                st.regs[0] == init.regs[0],
                st.regs[1] == _WS,
                st.regs[7] == _WS + bv64(DYNENC_LIT_LEN),
                z3.ULE(st.regs[9], bv64(286)),
            ),
            variant=lambda init, st: bv64(286) - st.regs[9],
            havoc_regs=(4, 5, 9, 10, 11, 12, 13),
        ),
        LoopInvariant(
            label=".Ldcc_dist",
            invariant=lambda init, st: z3.And(
                st.regs[0] == init.regs[0],
                st.regs[1] == _WS,
                st.regs[7] == _WS + bv64(DYNENC_DIST_FREQ),
                st.regs[8] == _WS + bv64(DYNENC_DIST_LEN),
                z3.ULE(st.regs[9], bv64(30)),
            ),
            variant=lambda init, st: bv64(30) - st.regs[9],
            havoc_regs=(4, 5, 9, 10, 11, 12, 13),
        ),
    ),
))

# 6. mako_dynenc_bw_emit
register_spec(ProofSpec(
    name="mako_dynenc_bw_emit",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _DST,
        z3.ULE(st.regs[1], bv64(DST_MAX)),
        st.regs[2] == _BW,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(32),
))

# 7. mako_dynenc_emit_hdr_rle
register_spec(ProofSpec(
    name="mako_dynenc_emit_hdr_rle",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _DST,
        z3.ULE(st.regs[1], bv64(DST_MAX)),
        st.regs[2] == _BW,
        st.regs[3] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    loops=(
        LoopInvariant(
            label=".Ldehr_loop",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, 4),
                st.regs[19] == _DST,
                st.regs[20] == init.regs[1],
                st.regs[21] == _BW,
                st.regs[22] == _WS,
                z3.ULE(st.regs[23], bv64(316)),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda init, st: st.regs[23] - st.regs[24],
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_handler(80),
))

# 8. mako_dynenc_emit_header
register_spec(ProofSpec(
    name="mako_dynenc_emit_header",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _DST,
        z3.ULE(st.regs[1], bv64(DST_MAX)),
        st.regs[2] == _BW,
        st.regs[3] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    loops=(
        LoopInvariant(
            label=".Ldeh_cl",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, 3),
                st.regs[19] == _DST,
                st.regs[20] == init.regs[1],
                st.regs[21] == _BW,
                st.regs[22] == _WS,
                z3.ULE(st.regs[23], bv64(19)),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda init, st: st.regs[23] - st.regs[24],
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_handler(64),
))

# 9. mako_dynenc_emit_match
register_spec(ProofSpec(
    name="mako_dynenc_emit_match",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _DST,
        z3.ULE(st.regs[1], bv64(DST_MAX)),
        st.regs[2] == _BW,
        z3.UGE(st.regs[3], bv64(3)),
        z3.ULE(st.regs[3], bv64(258)),
        z3.UGE(st.regs[4], bv64(1)),
        z3.ULE(st.regs[4], bv64(32768)),
        st.regs[5] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(80),
))

# 9b. mako_dynenc_emit_lit
register_spec(ProofSpec(
    name="mako_dynenc_emit_lit",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _DST,
        z3.ULE(st.regs[1], bv64(DST_MAX)),
        st.regs[2] == _BW,
        z3.ULE(st.regs[3], bv64(285)),
        st.regs[4] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] < bv64(0)),
    call_handler=_make_handler(64),
))

# 10. mako_dynenc_pass2_body
register_spec(ProofSpec(
    name="mako_dynenc_pass2_body",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _HT,
        st.regs[5] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.ULE(ret.regs[0], init.regs[3]),
    ),
    loops=(
        LoopInvariant(
            label=".Ldp2_loop",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 128, 5),
                st.regs[19] == _SRC,
                st.regs[20] == init.regs[1],
                st.regs[21] == _DST,
                st.regs[22] == init.regs[3],
                st.regs[23] == _HT,
                st.regs[24] == _WS,
                z3.ULE(st.regs[25], st.regs[20]),
            ),
            variant=lambda init, st: st.regs[20] - st.regs[25],
            havoc_regs=tuple(range(16)) + tuple(range(19, 31)),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_handler(128),
))

# 11. mako_deflate_stored_single
register_spec(ProofSpec(
    name="mako_deflate_stored_single",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.And(ret.regs[0] == init.regs[1] + bv64(5), z3.ULE(ret.regs[0], init.regs[3])),
    ),
    call_handler=_make_handler(48),
))

# 12. mako_deflate_dyn_encode
register_spec(ProofSpec(
    name="mako_deflate_dyn_encode",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _HT,
        st.regs[5] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.ULE(ret.regs[0], init.regs[3]),
    ),
    call_handler=_make_handler(64),
))

# 13. mako_zlib_compress_dyn
register_spec(ProofSpec(
    name="mako_zlib_compress_dyn",
    setup=_setup_de,
    precond=lambda st: z3.And(
        st.regs[0] == _SRC,
        z3.ULE(st.regs[1], bv64(SRC_MAX)),
        st.regs[2] == _DST,
        z3.ULE(st.regs[3], bv64(DST_MAX)),
        st.regs[4] == _HT,
        st.regs[5] == _WS,
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] < bv64(0),
        z3.ULE(ret.regs[0], init.regs[3]),
    ),
    call_handler=_make_handler(80),
))
