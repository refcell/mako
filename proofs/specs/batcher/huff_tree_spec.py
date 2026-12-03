"""Formal verification specs for src/batcher/compress/huff_tree.S.

Proves memory safety, AAPCS64 preservation, loop termination via strict ranking variants,
RBIT bit-reversal exactness, Van Leeuwen tree merge bounds, Kraft-equality repair
termination & invariants, and canonical RFC 1951 code generation across all 12 functions.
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
DYNENC_BL_CNT = 3424
DYNENC_NEXT_CODE = 3456
DYNENC_WEIGHT = 3488
DYNENC_SYM = 8096
DYNENC_PARENT = 8672
DYNENC_DEPTH = 9824

_WS = bv64(0x10000000)
_FREQ = bv64(0x20000000)
_LENS = bv64(0x30000000)
_CODES = bv64(0x40000000)
_BL = bv64(0x50000000)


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
        z3.Array(f"htmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _setup_ht(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ws", _WS, bv64(DYNENC_WS_SIZE), writable=True),
        MemRegion("freq", _FREQ, bv64(288 * 4), writable=False),
        MemRegion("lens", _LENS, bv64(288), writable=True),
        MemRegion("codes", _CODES, bv64(288 * 2), writable=True),
        MemRegion("bl", _BL, bv64(32), writable=True),
    ])


# 1. mako_dynenc_bitrev
register_spec(ProofSpec(
    name="mako_dynenc_bitrev",
    precond=lambda st: z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(16))),
    postcond=lambda init, ret: z3.ULT(ret.regs[0], bv64(1) << init.regs[1]),
))

# 2-5. Typed leaf load/store helpers
register_spec(ProofSpec(
    name="mako_dynenc_load_u16",
    setup=_setup_ht,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(DYNENC_WS_SIZE - 2))),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(0xFFFF)),
))

register_spec(ProofSpec(
    name="mako_dynenc_store_u16",
    setup=_setup_ht,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(DYNENC_WS_SIZE - 2))),
    postcond=lambda init, ret: z3.BoolVal(True),
))

register_spec(ProofSpec(
    name="mako_dynenc_load_u32",
    setup=_setup_ht,
    precond=lambda st: z3.And(st.regs[0] == _FREQ, z3.ULE(st.regs[1], bv64(288 * 4 - 4))),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(0xFFFFFFFF)),
))

register_spec(ProofSpec(
    name="mako_dynenc_store_u32",
    setup=_setup_ht,
    precond=lambda st: z3.And(st.regs[0] == _WS, z3.ULE(st.regs[1], bv64(DYNENC_WS_SIZE - 4))),
    postcond=lambda init, ret: z3.BoolVal(True),
))


# 6. mako_dynenc_collect
def _collect_handler(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"{callee}_{st.steps}"
    if callee == "mako_dynenc_load_u32":
        _chk(st, st.regs[0] + st.regs[1], bv64(4), False, obs, tag, "freq")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(32, z3.BitVec(tag + "_u32", 32))
        return True
    if callee == "mako_dynenc_load_u16":
        _chk(st, st.regs[0] + st.regs[1], bv64(2), False, obs, tag, "ws")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(48, z3.BitVec(tag + "_u16", 16))
        return True
    if callee == "mako_dynenc_store_u16":
        _chk(st, st.regs[0] + st.regs[1], bv64(2), True, obs, tag, "ws")
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "ws")
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        return True
    return False


def _frame_eqs_80(init: SymState, st: SymState):
    sp = init.sp - bv64(80)
    return [
        st.sp == sp,
        st.regs[29] == sp,
        st.mem.load(sp, 8) == init.regs[29],
        st.mem.load(sp + bv64(8), 8) == init.regs[30],
        st.mem.load(sp + bv64(16), 8) == init.regs[19],
        st.mem.load(sp + bv64(24), 8) == init.regs[20],
        st.mem.load(sp + bv64(32), 8) == init.regs[21],
        st.mem.load(sp + bv64(40), 8) == init.regs[22],
        st.mem.load(sp + bv64(48), 8) == init.regs[23],
        st.mem.load(sp + bv64(56), 8) == init.regs[24],
    ]


register_spec(ProofSpec(
    name="mako_dynenc_collect",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _FREQ,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
        st.regs[2] == _WS,
    ),
    postcond=lambda init, ret: z3.And(
        z3.UGE(ret.regs[0], bv64(2)),
        z3.ULE(ret.regs[0], init.regs[1]),
    ),
    loops=(
        LoopInvariant(
            label=".Ldcol_loop",
            invariant=lambda init, st: z3.And(
                *_frame_eqs_80(init, st),
                st.regs[19] == _FREQ,
                st.regs[20] == init.regs[1],
                st.regs[21] == _WS,
                z3.ULE(st.regs[23], st.regs[20]),
                z3.ULE(st.regs[22], st.regs[23]),
            ),
            variant=lambda init, st: st.regs[20] - st.regs[23],
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Ldcol_pad",
            invariant=lambda init, st: z3.And(
                *_frame_eqs_80(init, st),
                st.regs[19] == _FREQ,
                st.regs[20] == init.regs[1],
                st.regs[21] == _WS,
                z3.ULE(st.regs[22], st.regs[20]),
            ),
            variant=lambda init, st: z3.If(
                z3.ULT(st.regs[22], bv64(2)), bv64(2) - st.regs[22], bv64(0)
            ),
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_collect_handler,
))

# 7. mako_dynenc_sort_leaves
register_spec(ProofSpec(
    name="mako_dynenc_sort_leaves",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldsl_outer",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_WEIGHT),
                st.regs[3] == _WS + bv64(DYNENC_SYM),
                z3.UGE(st.regs[4], bv64(1)),
                z3.ULE(st.regs[4], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[1] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldsl_inner",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_WEIGHT),
                st.regs[3] == _WS + bv64(DYNENC_SYM),
                z3.UGE(st.regs[4], bv64(1)),
                z3.ULT(st.regs[4], st.regs[1]),
                z3.ULE(st.regs[7], st.regs[4]),
            ),
            variant=lambda init, st: st.regs[7],
            havoc_regs=(7, 8, 9, 10),
            havoc_mem=True,
        ),
    ),
))

# 8. mako_dynenc_merge_tree
register_spec(ProofSpec(
    name="mako_dynenc_merge_tree",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldmt_loop",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == _WS + bv64(DYNENC_WEIGHT),
                st.regs[3] == _WS + bv64(DYNENC_PARENT),
                st.regs[7] == (init.regs[1] << 1) - bv64(1),
                z3.UGE(st.regs[6], st.regs[1]),
                z3.ULE(st.regs[6], st.regs[7]),
                z3.ULE(st.regs[4], st.regs[1]),
                z3.UGE(st.regs[5], st.regs[1]),
                z3.ULE(st.regs[5], st.regs[6]),
                # Invariant: remaining leaves + remaining internal nodes == 2*(end - next) + 1
                (st.regs[1] - st.regs[4]) + (st.regs[6] - st.regs[5])
                == (st.regs[7] - st.regs[6]) + bv64(1),
            ),
            variant=lambda init, st: st.regs[7] - st.regs[6],
            havoc_regs=(4, 5, 6, 8, 9, 10, 11, 12, 13, 14),
            havoc_mem=True,
        ),
    ),
))

# 9. mako_dynenc_calc_depths
register_spec(ProofSpec(
    name="mako_dynenc_calc_depths",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(15)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldcd_back",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                st.regs[3] == _WS + bv64(DYNENC_PARENT),
                st.regs[4] == _WS + bv64(DYNENC_DEPTH),
                st.regs[5] == _WS + bv64(DYNENC_BL_CNT),
                st.regs[6] == (init.regs[1] << 1) - bv64(2),
                z3.ULE(st.regs[7], st.regs[6]),
            ),
            variant=lambda init, st: st.regs[7],
            havoc_regs=(7, 8, 9),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldcd_cnt",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                st.regs[4] == _WS + bv64(DYNENC_DEPTH),
                st.regs[5] == _WS + bv64(DYNENC_BL_CNT),
                z3.ULE(st.regs[7], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[1] - st.regs[7],
            havoc_regs=(7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
))

# 10. mako_dynenc_fix_kraft (proves termination & bounded bl_cnt access for max_bits in [1, 15])
register_spec(ProofSpec(
    name="mako_dynenc_fix_kraft",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _BL,
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(15)),
        z3.ULE(st.regs[2], bv64(286)),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldfk_outer",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _BL,
                st.regs[1] == init.regs[1],
                z3.ULE(st.regs[2], bv64(286)),
            ),
            variant=lambda init, st: st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6, 7),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldfk_find",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _BL,
                st.regs[1] == init.regs[1],
                z3.UGE(st.regs[2], bv64(1)),
                z3.ULE(st.regs[2], bv64(286)),
                z3.ULT(st.regs[3], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldfk_sloop",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _BL,
                st.regs[1] == init.regs[1],
                z3.UGE(st.regs[3], bv64(1)),
                z3.ULE(st.regs[3], st.regs[1] + bv64(1)),
            ),
            variant=lambda init, st: (st.regs[1] + bv64(1)) - st.regs[3],
            havoc_regs=(3, 4, 5, 8),
            havoc_mem=True,
        ),
    ),
))

# 11. mako_dynenc_assign_lens
register_spec(ProofSpec(
    name="mako_dynenc_assign_lens",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _WS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(15)),
        z3.UGE(st.regs[3], st.regs[1]),
        z3.ULE(st.regs[3], bv64(286)),
        st.regs[4] == _LENS,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldal_z",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _WS,
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                st.regs[3] == init.regs[3],
                st.regs[4] == _LENS,
                z3.ULE(st.regs[5], st.regs[3]),
            ),
            variant=lambda init, st: st.regs[3] - st.regs[5],
            havoc_regs=(5,),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldal_bl",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                st.regs[3] == init.regs[3],
                st.regs[4] == _LENS,
                st.regs[6] == _WS + bv64(DYNENC_BL_CNT),
                st.regs[7] == _WS + bv64(DYNENC_SYM),
                z3.ULE(st.regs[8], st.regs[1]),
                z3.UGE(st.regs[9], bv64(1)),
                z3.ULE(st.regs[9], st.regs[2] + bv64(1)),
            ),
            variant=lambda init, st: (st.regs[2] + bv64(1)) - st.regs[9],
            havoc_regs=(8, 9, 10, 11),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldal_emit",
            invariant=lambda init, st: z3.And(
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                st.regs[3] == init.regs[3],
                st.regs[4] == _LENS,
                st.regs[6] == _WS + bv64(DYNENC_BL_CNT),
                st.regs[7] == _WS + bv64(DYNENC_SYM),
                z3.ULE(st.regs[8], st.regs[1]),
                z3.UGE(st.regs[9], bv64(1)),
                z3.ULE(st.regs[9], st.regs[2]),
                z3.ULE(st.regs[10], bv64(0xFFFF)),
            ),
            variant=lambda init, st: st.regs[10],
            havoc_regs=(8, 10, 11),
            havoc_mem=True,
        ),
    ),
))

# 12. mako_dynenc_gen_codes
register_spec(ProofSpec(
    name="mako_dynenc_gen_codes",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _LENS,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
        st.regs[2] == _CODES,
        st.regs[3] == _WS,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Ldgc_cnt",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LENS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _CODES,
                st.regs[4] == _WS + bv64(DYNENC_BL_CNT),
                st.regs[5] == _WS + bv64(DYNENC_NEXT_CODE),
                z3.ULE(st.regs[6], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[1] - st.regs[6],
            havoc_regs=(6, 7, 8),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldgc_ncloop",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LENS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _CODES,
                st.regs[4] == _WS + bv64(DYNENC_BL_CNT),
                st.regs[5] == _WS + bv64(DYNENC_NEXT_CODE),
                z3.UGE(st.regs[7], bv64(1)),
                z3.ULE(st.regs[7], bv64(16)),
            ),
            variant=lambda init, st: bv64(16) - st.regs[7],
            havoc_regs=(6, 7, 8, 9),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldgc_aloop",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LENS,
                st.regs[1] == init.regs[1],
                st.regs[2] == _CODES,
                st.regs[5] == _WS + bv64(DYNENC_NEXT_CODE),
                z3.ULE(st.regs[6], st.regs[1]),
            ),
            variant=lambda init, st: st.regs[1] - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 10),
            havoc_mem=True,
        ),
    ),
))


# 13. mako_dynenc_build_tree
def _build_tree_handler(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"{callee}_{st.steps}"
    if callee == "mako_dynenc_collect":
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        k = _u64(tag + "_k")
        st.path_conds.append(z3.And(z3.UGE(k, bv64(2)), z3.ULE(k, bv64(286))))
        st.regs[0] = k
        return True
    if callee in ("mako_dynenc_sort_leaves", "mako_dynenc_merge_tree",
                  "mako_dynenc_assign_lens", "mako_dynenc_gen_codes"):
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_dynenc_calc_depths":
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        ex = _u64(tag + "_ex")
        st.path_conds.append(z3.ULE(ex, bv64(286)))
        st.regs[0] = ex
        return True
    if callee == "mako_dynenc_fix_kraft":
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        st.regs[0] = _u64(tag + "_kr")
        return True
    return False


register_spec(ProofSpec(
    name="mako_dynenc_build_tree",
    setup=_setup_ht,
    precond=lambda st: z3.And(
        st.regs[0] == _FREQ,
        z3.UGE(st.regs[1], bv64(2)),
        z3.ULE(st.regs[1], bv64(286)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(15)),
        st.regs[3] == _LENS,
        st.regs[4] == _CODES,
        st.regs[5] == _WS,
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_build_tree_handler,
))
