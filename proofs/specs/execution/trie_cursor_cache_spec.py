"""Formal Z3 specifications for Block-Bound Cursor Cache & Cursor Factory
(src/execution/trie/cursor_cache.S, 53 functions).
"""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_FULL = -14

TRIE_MAX_NIBBLES = 64
BNODE_SIZE = 576
BC_SIZE = 32
BC_ENT_SIZE = 1024
TCUR_CACHE = 0
TCUR_POS = 8
TCUR_IS_STORAGE = 16
TCUR_ADDR = 32
TCUR_SIZE = 64

HSTATE_SIZE = 64
HACC_ENT_SIZE = 128
HSTOR_ENT_SIZE = 128
HACUR_SIZE = 32
HSCUR_SIZE = 80
HSCUR_ADDR = 48
THIST_SIZE = 64

CC_OP_NONE = 0
CC_OP_SEEK = 1
CC_OP_SEEK_EXACT = 2
CC_OP_NEXT = 3
CC_ENT_F_LIVE = 1

CC_TENT_OP = 0
CC_TENT_IS_STOR = 8
CC_TENT_IN_PLEN = 16
CC_TENT_FOUND = 24
CC_TENT_OUT_PLEN = 32
CC_TENT_FLAGS = 40
CC_TENT_ADDR = 48
CC_TENT_IN_PATH = 80
CC_TENT_OUT_PATH = 144
CC_TENT_NODE = 208
CC_TENT_SHIFT = 10
CC_TENT_SIZE = 1024

CC_AENT_OP = 0
CC_AENT_FOUND = 8
CC_AENT_FLAGS = 16
CC_AENT_IN_KEY = 32
CC_AENT_VAL = 64
CC_AENT_SHIFT = 8
CC_AENT_SIZE = 256

CC_SENT_OP = 0
CC_SENT_FOUND = 8
CC_SENT_FLAGS = 16
CC_SENT_ADDR = 32
CC_SENT_IN_SLOT = 64
CC_SENT_VAL = 96
CC_SENT_SHIFT = 8
CC_SENT_SIZE = 256

CC_EENT_ADDR = 0
CC_EENT_EMPTY = 32
CC_EENT_FLAGS = 40
CC_EENT_SHIFT = 6
CC_EENT_SIZE = 64

CC_T_ENTS = 0
CC_T_CAP = 8
CC_T_LEN = 16
CC_T_EVICT = 24
CC_A_ENTS = 32
CC_A_CAP = 40
CC_A_LEN = 48
CC_A_EVICT = 56
CC_S_ENTS = 64
CC_S_CAP = 72
CC_S_LEN = 80
CC_S_EVICT = 88
CC_E_ENTS = 96
CC_E_CAP = 104
CC_E_LEN = 112
CC_E_EVICT = 120
CC_TARGET_BLK = 128
CC_BOUND = 136
CC_HITS = 144
CC_MISSES = 152
CC_EVICTIONS = 160
CC_FLUSHES = 168
CC_SIZE = 192

CFAC_TARGET_BLK = 0
CFAC_BCACHE = 8
CFAC_HBASE = 16
CFAC_HOVERLAY = 24
CFAC_CACHE = 32
CFAC_FLAGS = 40
CFAC_OPENED = 48
CFAC_SIZE = 64
CFAC_F_BOUND = 1
CFAC_F_HAS_TRIE = 2
CFAC_F_HAS_HASHED = 4

CTCUR_INNER = 0
CTCUR_CACHE = 64
CTCUR_HAS_POS = 72
CTCUR_POS_PLEN = 80
CTCUR_PEND_OP = 88
CTCUR_PEND_PLEN = 96
CTCUR_HITS = 104
CTCUR_MISSES = 112
CTCUR_POS_PATH = 128
CTCUR_PEND_PATH = 192
CTCUR_SIZE = 256

CHACUR_INNER = 0
CHACUR_CACHE = 32
CHACUR_HAS_POS = 40
CHACUR_PEND_OP = 48
CHACUR_HITS = 56
CHACUR_MISSES = 64
CHACUR_POS_KEY = 80
CHACUR_PEND_KEY = 112
CHACUR_SIZE = 160

CHSCUR_INNER = 0
CHSCUR_CACHE = 80
CHSCUR_HAS_POS = 88
CHSCUR_PEND_OP = 96
CHSCUR_HITS = 104
CHSCUR_MISSES = 112
CHSCUR_POS_SLOT = 128
CHSCUR_PEND_SLOT = 160
CHSCUR_SIZE = 208

# Pairwise-disjoint concrete addresses strictly below sp_0 >= 0x10000000.
_CC_BASE = 0x00100000
_FAC_BASE = 0x00110000
_BC_BASE = 0x00120000
_TH_BASE = 0x00130000
_HB_BASE = 0x00140000
_HO_BASE = 0x00150000
_CUR_BASE = 0x00160000
_OUT_BASE = 0x00170000
_ENT_BASE = 0x00180000
_DST_BASE = 0x00190000
_ADDR_BASE = 0x001A0000
_KEY_BASE = 0x001B0000
_SLOT_BASE = 0x001C0000
_PATH_BASE = 0x001D0000
_VAL_BASE = 0x001E0000
_TENTS_BASE = 0x02000000
_AENTS_BASE = 0x03000000
_SENTS_BASE = 0x04000000
_EENTS_BASE = 0x05000000

_MAX_CAP = bv64(0x1000)
_ALL_CALLER = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
_FRESH_SEQ = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _FRESH_SEQ
    _FRESH_SEQ += 1
    return z3.BitVec(f"{prefix}_{_FRESH_SEQ}", 64)


def _guard(st: SymState, cond: z3.BoolRef) -> z3.BoolRef:
    return cond if not st.path_conds else z3.Implies(z3.And(*st.path_conds), cond)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _stack_reg(st: SymState) -> MemRegion:
    return MemRegion(
        "stack", st.stack_top - bv64(st.stack_limit), bv64(st.stack_limit), writable=True,
    )


def _any_r(st: SymState, a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
    regs = list(st.regions) + [_stack_reg(st)]
    return z3.Or(*[_in_reg(a, sz, r) for r in regs])


def _any_w(st: SymState, a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
    wregs = [r for r in st.regions if r.writable] + [_stack_reg(st)]
    return z3.Or(*[_in_reg(a, sz, r) for r in wregs])


def _saved_frame(
    e: SymState, st: SymState, frame_sz: int, saved_regs: Tuple[int, ...],
) -> List[z3.BoolRef]:
    cs = [
        st.sp == e.sp - bv64(frame_sz),
        st.regs[29] == st.sp,
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(saved_regs):
        cs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == e.regs[r])
    return cs


def _u64_sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64((1 << 64) - 1), s)


def _norm_sym(target: str) -> str:
    return target[1:] if target.startswith("_") else target


def _nullable(x: z3.BitVecRef, base: int) -> z3.BoolRef:
    return z3.Or(x == bv64(0), x == bv64(base))


# ============================================================================
# Shared compositional call handler for cursor_cache.S
# ============================================================================

def _cc_call_handler(
    st: SymState,
    target: str,
    obs: List[Tuple[str, z3.BoolRef]],
    *,
    bcache_ent_ptr: z3.BitVecRef | None = None,
    t_len_bound: z3.BitVecRef | None = None,
    a_len_bound: z3.BitVecRef | None = None,
    s_len_bound: z3.BitVecRef | None = None,
    e_len_bound: z3.BitVecRef | None = None,
) -> None:
    sym = _norm_sym(target)

    if sym == "mako_trie_memcpy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obs.append(("memcpy_bounds", _guard(
            st,
            z3.Or(n == bv64(0), z3.And(_any_w(st, dst, n), _any_r(st, src, n))),
        )))
        clobber_caller_saved(st, "memcpy")
        return

    if sym == "mako_trie_eq32":
        obs.append(("eq32_bounds", _guard(
            st, z3.And(_any_r(st, st.regs[0], bv64(32)), _any_r(st, st.regs[1], bv64(32))),
        )))
        r = _fresh("eq32")
        clobber_caller_saved(st, "eq32")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_nib_cmp":
        p0, l0, p1, l1 = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obs.append(("nib_cmp_bounds", _guard(
            st,
            z3.And(
                z3.ULE(l0, bv64(TRIE_MAX_NIBBLES)),
                z3.ULE(l1, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(l0 == bv64(0), _any_r(st, p0, l0)),
                z3.Or(l1 == bv64(0), _any_r(st, p1, l1)),
            ),
        )))
        r = _fresh("ncmp")
        clobber_caller_saved(st, "ncmp")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccache_flush_counts":
        obs.append(("flush_counts_cc", _guard(st, _any_w(st, st.regs[0], bv64(CC_SIZE)))))
        clobber_caller_saved(st, "flush_cnt")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccache_trie_find":
        cc, is_stor, addr, path, plen = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        obs.append(("trie_find_bounds", _guard(
            st,
            z3.And(
                z3.Or(cc == bv64(0), _any_r(st, cc, bv64(CC_SIZE))),
                z3.ULE(plen, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(is_stor == bv64(0), addr == bv64(0), _any_r(st, addr, bv64(32))),
                z3.Or(plen == bv64(0), _any_r(st, path, plen)),
            ),
        )))
        r = _fresh("tfind")
        clobber_caller_saved(st, "tfind")
        st.regs[0] = r
        bound = t_len_bound if t_len_bound is not None else _MAX_CAP
        st.path_conds.append(z3.Or(r == bv64(-1), z3.ULT(r, bound)))
        return

    if sym == "mako_trie_ccache_trie_write_slot":
        dst, is_stor, addr, in_p, in_l, ent = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6],
        )
        obs.append(("twrite_bounds", _guard(
            st,
            z3.And(
                _any_w(st, dst, bv64(CC_TENT_SIZE)),
                z3.ULE(in_l, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(is_stor == bv64(0), addr == bv64(0), _any_r(st, addr, bv64(32))),
                z3.Or(in_l == bv64(0), _any_r(st, in_p, in_l)),
                z3.Or(ent == bv64(0), _any_r(st, ent, bv64(BC_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "twrite")
        return

    if sym == "mako_trie_ccache_trie_read_ent":
        obs.append(("tread_bounds", _guard(
            st,
            z3.And(
                _any_r(st, st.regs[0], bv64(CC_TENT_SIZE)),
                _any_w(st, st.regs[1], bv64(BC_ENT_SIZE)),
            ),
        )))
        clobber_caller_saved(st, "tread")
        return

    if sym == "mako_trie_ccache_trie_put":
        cc, is_stor, addr, in_p, in_l, ent = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6],
        )
        obs.append(("tput_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cc, bv64(CC_SIZE)),
                z3.ULE(in_l, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(is_stor == bv64(0), addr == bv64(0), _any_r(st, addr, bv64(32))),
                z3.Or(in_l == bv64(0), _any_r(st, in_p, in_l)),
                z3.Or(ent == bv64(0), _any_r(st, ent, bv64(BC_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "tput")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccache_acc_find":
        cc, key = st.regs[0], st.regs[2]
        obs.append(("afind_bounds", _guard(
            st,
            z3.And(_any_r(st, cc, bv64(CC_SIZE)), _any_r(st, key, bv64(32))),
        )))
        r = _fresh("afind")
        clobber_caller_saved(st, "afind")
        st.regs[0] = r
        bound = a_len_bound if a_len_bound is not None else _MAX_CAP
        st.path_conds.append(z3.Or(r == bv64(-1), z3.ULT(r, bound)))
        return

    if sym == "mako_trie_ccache_acc_put":
        cc, key, found, val = st.regs[0], st.regs[2], st.regs[3], st.regs[4]
        obs.append(("aput_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cc, bv64(CC_SIZE)),
                _any_r(st, key, bv64(32)),
                z3.Or(found == bv64(0), _any_r(st, val, bv64(HACC_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "aput")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccache_acc_write_slot":
        dst, key, found, val = st.regs[0], st.regs[2], st.regs[3], st.regs[4]
        obs.append(("awrite_bounds", _guard(
            st,
            z3.And(
                _any_w(st, dst, bv64(CC_AENT_SIZE)),
                _any_r(st, key, bv64(32)),
                z3.Or(found == bv64(0), val == bv64(0), _any_r(st, val, bv64(HACC_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "awrite")
        return

    if sym == "mako_trie_ccache_stor_find":
        cc, addr, slot = st.regs[0], st.regs[2], st.regs[3]
        obs.append(("sfind_bounds", _guard(
            st,
            z3.And(
                _any_r(st, cc, bv64(CC_SIZE)),
                _any_r(st, addr, bv64(32)),
                _any_r(st, slot, bv64(32)),
            ),
        )))
        r = _fresh("sfind")
        clobber_caller_saved(st, "sfind")
        st.regs[0] = r
        bound = s_len_bound if s_len_bound is not None else _MAX_CAP
        st.path_conds.append(z3.Or(r == bv64(-1), z3.ULT(r, bound)))
        return

    if sym == "mako_trie_ccache_stor_write_slot":
        dst, addr, slot, found, val = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        obs.append(("swrite_bounds", _guard(
            st,
            z3.And(
                _any_w(st, dst, bv64(CC_SENT_SIZE)),
                _any_r(st, addr, bv64(32)),
                _any_r(st, slot, bv64(32)),
                z3.Or(found == bv64(0), val == bv64(0), _any_r(st, val, bv64(HSTOR_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "swrite")
        return

    if sym == "mako_trie_ccache_stor_put":
        cc, addr, slot, found, val = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5],
        )
        obs.append(("sput_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cc, bv64(CC_SIZE)),
                _any_r(st, addr, bv64(32)),
                _any_r(st, slot, bv64(32)),
                z3.Or(found == bv64(0), _any_r(st, val, bv64(HSTOR_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "sput")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccache_empty_find":
        cc, addr = st.regs[0], st.regs[1]
        obs.append(("efind_bounds", _guard(
            st,
            z3.And(_any_r(st, cc, bv64(CC_SIZE)), _any_r(st, addr, bv64(32))),
        )))
        r = _fresh("efind")
        clobber_caller_saved(st, "efind")
        st.regs[0] = r
        bound = e_len_bound if e_len_bound is not None else _MAX_CAP
        st.path_conds.append(z3.Or(r == bv64(-1), z3.ULT(r, bound)))
        return

    if sym == "mako_trie_ccache_empty_put":
        cc, addr = st.regs[0], st.regs[1]
        obs.append(("eput_bounds", _guard(
            st,
            z3.And(_any_w(st, cc, bv64(CC_SIZE)), _any_r(st, addr, bv64(32))),
        )))
        clobber_caller_saved(st, "eput")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_hist_materialize_at":
        th, bc = st.regs[0], st.regs[2]
        obs.append(("mat_bounds", _guard(
            st,
            z3.And(_any_r(st, th, bv64(THIST_SIZE)), _any_w(st, bc, bv64(BC_SIZE))),
        )))
        r = _fresh("mat_rc")
        clobber_caller_saved(st, "mat")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_BOUNDS), r == bv64(MAKO_ERR_FULL), r >= 0))
        return

    if sym == "mako_trie_cfac_init":
        obs.append(("cfac_init_bounds", _guard(st, _any_w(st, st.regs[0], bv64(CFAC_SIZE)))))
        r = _fresh("cfac_rc")
        clobber_caller_saved(st, "cfac_init")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
        return

    if sym == "mako_trie_cursor_init":
        cur, bc, is_s, addr = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obs.append(("tcur_init_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cur, bv64(TCUR_SIZE)),
                _any_r(st, bc, bv64(BC_SIZE)),
                z3.Or(is_s == bv64(0), _any_r(st, addr, bv64(32))),
            ),
        )))
        clobber_caller_saved(st, "tcur_init")
        return

    if sym in ("mako_trie_cursor_seek", "mako_trie_cursor_seek_exact"):
        cur, path, plen, outp = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obs.append((f"{sym}_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cur, bv64(TCUR_SIZE)),
                z3.ULE(plen, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(plen == bv64(0), _any_r(st, path, plen)),
                _any_w(st, outp, bv64(8)),
            ),
        )))
        r = _fresh("tseek_rc")
        if bcache_ent_ptr is not None:
            st.mem = store_le(st.mem, outp, bcache_ent_ptr, 8)
        clobber_caller_saved(st, "tseek")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))
        )
        return

    if sym == "mako_trie_cursor_next":
        cur, outp = st.regs[0], st.regs[1]
        obs.append(("tnext_bounds", _guard(
            st, z3.And(_any_w(st, cur, bv64(TCUR_SIZE)), _any_w(st, outp, bv64(8))),
        )))
        r = _fresh("tnext_rc")
        if bcache_ent_ptr is not None:
            st.mem = store_le(st.mem, outp, bcache_ent_ptr, 8)
        clobber_caller_saved(st, "tnext")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_trie_sync":
        obs.append(("tsync_bounds", _guard(st, _any_w(st, st.regs[0], bv64(CTCUR_SIZE)))))
        r = _fresh("tsync_rc")
        clobber_caller_saved(st, "tsync")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
        return

    if sym == "mako_trie_ccur_trie_set_pos":
        cur, found, ent = st.regs[0], st.regs[1], st.regs[2]
        obs.append(("tsetpos_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cur, bv64(CTCUR_SIZE)),
                z3.Or(found == bv64(0), _any_r(st, ent, bv64(BC_ENT_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "tsetpos")
        return

    if sym == "mako_trie_ccur_trie_apply_hit":
        cur, hit, ppath, pplen, oute = (
            st.regs[0], st.regs[1], st.regs[3], st.regs[4], st.regs[5],
        )
        obs.append(("tapply_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cur, bv64(CTCUR_SIZE)),
                _any_r(st, hit, bv64(CC_TENT_SIZE)),
                z3.ULE(pplen, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(pplen == bv64(0), _any_r(st, ppath, pplen)),
                _any_w(st, oute, bv64(BC_ENT_SIZE)),
            ),
        )))
        r = _fresh("tapply_rc")
        clobber_caller_saved(st, "tapply")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_trie_seek_op":
        cur, path, plen, oute = st.regs[0], st.regs[2], st.regs[3], st.regs[4]
        obs.append(("tseekop_bounds", _guard(
            st,
            z3.And(
                z3.Or(cur == bv64(0), _any_w(st, cur, bv64(CTCUR_SIZE))),
                z3.Or(
                    z3.UGT(plen, bv64(TRIE_MAX_NIBBLES)),
                    plen == bv64(0),
                    _any_r(st, path, plen),
                ),
                z3.Or(oute == bv64(0), _any_w(st, oute, bv64(BC_ENT_SIZE))),
            ),
        )))
        r = _fresh("tseekop_rc")
        clobber_caller_saved(st, "tseekop")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))
        )
        return

    if sym == "mako_trie_ccur_trie_next_unpos":
        obs.append(("tnunpos_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(CTCUR_SIZE)),
                _any_w(st, st.regs[1], bv64(BC_ENT_SIZE)),
            ),
        )))
        r = _fresh("tnunpos_rc")
        clobber_caller_saved(st, "tnunpos")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))
        )
        return

    if sym == "mako_trie_ccur_trie_next_miss":
        cur, cc, opath, oplen, oute = (
            st.regs[0], st.regs[1], st.regs[3], st.regs[4], st.regs[6],
        )
        obs.append(("tnmiss_bounds", _guard(
            st,
            z3.And(
                _any_w(st, cur, bv64(CTCUR_SIZE)),
                _any_w(st, cc, bv64(CC_SIZE)),
                z3.ULE(oplen, bv64(TRIE_MAX_NIBBLES)),
                z3.Or(oplen == bv64(0), _any_r(st, opath, oplen)),
                _any_w(st, oute, bv64(BC_ENT_SIZE)),
            ),
        )))
        r = _fresh("tnmiss_rc")
        clobber_caller_saved(st, "tnmiss")
        st.regs[0] = r
        st.path_conds.append(
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))
        )
        return

    if sym == "mako_trie_hcur_acc_init":
        obs.append(("ha_init_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HACUR_SIZE)),
                z3.Or(st.regs[1] == bv64(0), _any_r(st, st.regs[1], bv64(HSTATE_SIZE))),
                z3.Or(st.regs[2] == bv64(0), _any_r(st, st.regs[2], bv64(HSTATE_SIZE))),
            ),
        )))
        clobber_caller_saved(st, "ha_init")
        return

    if sym == "mako_trie_hcur_acc_seek":
        obs.append(("ha_seek_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HACUR_SIZE)),
                _any_r(st, st.regs[1], bv64(32)),
                _any_w(st, st.regs[2], bv64(HACC_ENT_SIZE)),
            ),
        )))
        r = _fresh("haseek_rc")
        clobber_caller_saved(st, "ha_seek")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_hcur_acc_next":
        obs.append(("ha_next_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HACUR_SIZE)),
                _any_w(st, st.regs[1], bv64(HACC_ENT_SIZE)),
            ),
        )))
        r = _fresh("hanext_rc")
        clobber_caller_saved(st, "ha_next")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_hacc_sync":
        obs.append(("cha_sync_bounds", _guard(st, _any_w(st, st.regs[0], bv64(CHACUR_SIZE)))))
        clobber_caller_saved(st, "cha_sync")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccur_hacc_apply_hit":
        obs.append(("cha_apply_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(CHACUR_SIZE)),
                _any_r(st, st.regs[1], bv64(CC_AENT_SIZE)),
                _any_r(st, st.regs[3], bv64(32)),
                _any_w(st, st.regs[4], bv64(HACC_ENT_SIZE)),
            ),
        )))
        r = _fresh("cha_apply_rc")
        clobber_caller_saved(st, "cha_apply")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_hacc_next_unpos":
        obs.append(("cha_unpos_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(CHACUR_SIZE)),
                _any_w(st, st.regs[1], bv64(HACC_ENT_SIZE)),
            ),
        )))
        r = _fresh("cha_unpos_rc")
        clobber_caller_saved(st, "cha_unpos")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_hcur_stor_init":
        obs.append(("hs_init_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HSCUR_SIZE)),
                z3.Or(st.regs[1] == bv64(0), _any_r(st, st.regs[1], bv64(HSTATE_SIZE))),
                z3.Or(st.regs[2] == bv64(0), _any_r(st, st.regs[2], bv64(HSTATE_SIZE))),
                _any_r(st, st.regs[3], bv64(32)),
            ),
        )))
        clobber_caller_saved(st, "hs_init")
        return

    if sym == "mako_trie_hcur_stor_set_addr":
        obs.append(("hs_saddr_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HSCUR_SIZE)),
                _any_r(st, st.regs[1], bv64(32)),
            ),
        )))
        clobber_caller_saved(st, "hs_saddr")
        return

    if sym == "mako_trie_hcur_stor_seek":
        obs.append(("hs_seek_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HSCUR_SIZE)),
                _any_r(st, st.regs[1], bv64(32)),
                _any_w(st, st.regs[2], bv64(HSTOR_ENT_SIZE)),
            ),
        )))
        r = _fresh("hsseek_rc")
        clobber_caller_saved(st, "hs_seek")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_hcur_stor_next":
        obs.append(("hs_next_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(HSCUR_SIZE)),
                _any_w(st, st.regs[1], bv64(HSTOR_ENT_SIZE)),
            ),
        )))
        r = _fresh("hsnext_rc")
        clobber_caller_saved(st, "hs_next")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_hcur_stor_is_empty":
        obs.append(("hs_empty_bounds", _guard(st, _any_r(st, st.regs[0], bv64(HSCUR_SIZE)))))
        r = _fresh("hsempty_rc")
        clobber_caller_saved(st, "hs_empty")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_hstor_sync":
        obs.append(("chs_sync_bounds", _guard(st, _any_w(st, st.regs[0], bv64(CHSCUR_SIZE)))))
        clobber_caller_saved(st, "chs_sync")
        st.regs[0] = bv64(MAKO_OK)
        return

    if sym == "mako_trie_ccur_hstor_apply_hit":
        obs.append(("chs_apply_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(CHSCUR_SIZE)),
                _any_r(st, st.regs[1], bv64(CC_SENT_SIZE)),
                _any_r(st, st.regs[3], bv64(32)),
                _any_w(st, st.regs[4], bv64(HSTOR_ENT_SIZE)),
            ),
        )))
        r = _fresh("chs_apply_rc")
        clobber_caller_saved(st, "chs_apply")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    if sym == "mako_trie_ccur_hstor_next_unpos":
        obs.append(("chs_unpos_bounds", _guard(
            st,
            z3.And(
                _any_w(st, st.regs[0], bv64(CHSCUR_SIZE)),
                _any_w(st, st.regs[1], bv64(HSTOR_ENT_SIZE)),
            ),
        )))
        r = _fresh("chs_unpos_rc")
        clobber_caller_saved(st, "chs_unpos")
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return

    raise AssertionError(f"unexpected call target in cursor_cache.S: {target}")


# ============================================================================
# Section 1: MakoCursorCache lifecycle, buffer binding, reset, and flush (7 fns)
# ============================================================================

def _spec_ccache_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CC_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        cc, blk = e.regs[0], e.regs[1]
        return z3.If(
            cc == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, cc + bv64(CC_T_ENTS), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_T_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_A_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_S_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_E_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_TARGET_BLK), 8) == blk,
                load_le(f.mem, cc + bv64(CC_BOUND), 8) == bv64(1),
                load_le(f.mem, cc + bv64(CC_HITS), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_MISSES), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_EVICTIONS), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_FLUSHES), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_init",
        setup=setup, precond=precond, postcond=postcond,
    )


def _make_bind_buf_spec(
    name: str, off_ents: int, off_cap: int, off_len: int, off_evict: int,
) -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CC_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        cc, ents, cap = e.regs[0], e.regs[1], e.regs[2]
        invalid = z3.Or(cc == bv64(0), z3.And(cap != bv64(0), ents == bv64(0)))
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, cc + bv64(off_ents), 8) == ents,
                load_le(f.mem, cc + bv64(off_cap), 8) == cap,
                load_le(f.mem, cc + bv64(off_len), 8) == bv64(0),
                load_le(f.mem, cc + bv64(off_evict), 8) == bv64(0),
            ),
        )

    return ProofSpec(name=name, setup=setup, precond=precond, postcond=postcond)


def _spec_ccache_reset() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CC_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        cc, blk = e.regs[0], e.regs[1]
        return z3.If(
            cc == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, cc + bv64(CC_T_ENTS), 8) == load_le(e.mem, cc + bv64(CC_T_ENTS), 8),
                load_le(f.mem, cc + bv64(CC_T_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_A_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_S_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_E_LEN), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_TARGET_BLK), 8) == blk,
                load_le(f.mem, cc + bv64(CC_BOUND), 8) == bv64(1),
                load_le(f.mem, cc + bv64(CC_HITS), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_MISSES), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_EVICTIONS), 8) == bv64(0),
                load_le(f.mem, cc + bv64(CC_FLUSHES), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_reset",
        setup=setup, precond=precond, postcond=postcond,
    )


def _spec_ccache_flush_counts() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CC_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        cc, dh, dm = e.regs[0], e.regs[1], e.regs[2]
        oh = load_le(e.mem, cc + bv64(CC_HITS), 8)
        om = load_le(e.mem, cc + bv64(CC_MISSES), 8)
        of = load_le(e.mem, cc + bv64(CC_FLUSHES), 8)
        return z3.If(
            cc == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, cc + bv64(CC_HITS), 8) == _u64_sat_add(oh, dh),
                load_le(f.mem, cc + bv64(CC_MISSES), 8) == _u64_sat_add(om, dm),
                load_le(f.mem, cc + bv64(CC_FLUSHES), 8) == _u64_sat_add(of, bv64(1)),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_flush_counts",
        setup=setup, precond=precond, postcond=postcond,
    )


# ============================================================================
# Section 2: Trie-node cache find / write / read / put (4 fns)
# ============================================================================

def _spec_ccache_trie_find() -> ProofSpec:
    t_len = z3.BitVec("tf_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=False),
            MemRegion("t_ents", bv64(_TENTS_BASE), t_len << bv64(CC_TENT_SHIFT), writable=False),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("path", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[3], _ADDR_BASE),
            _nullable(st.regs[4], _PATH_BASE),
            z3.ULE(t_len, _MAX_CAP),
            load_le(st.mem, bv64(_CC_BASE + CC_T_ENTS), 8) == bv64(_TENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_T_LEN), 8) == t_len,
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
            st.regs[19] == bv64(_TENTS_BASE),
            st.regs[20] == t_len,
            st.regs[21] == e.regs[1],
            st.regs[22] == e.regs[2],
            st.regs[23] == e.regs[3],
            st.regs[24] == e.regs[4],
            st.regs[25] == e.regs[5],
            z3.ULE(e.regs[5], bv64(TRIE_MAX_NIBBLES)),
            z3.Or(e.regs[2] == bv64(0), e.regs[3] == bv64(_ADDR_BASE)),
            z3.Or(e.regs[5] == bv64(0), e.regs[4] == bv64(_PATH_BASE)),
            z3.ULE(st.regs[26], t_len),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(-1), z3.ULT(r, t_len))

    return ProofSpec(
        name="mako_trie_ccache_trie_find",
        setup=setup, precond=precond, postcond=postcond,
        loops=[LoopInvariant(
            label=".Lcctf_loop",
            invariant=inv,
            variant=lambda e, st: t_len - st.regs[26],
            havoc_regs=_ALL_CALLER + (26, 27),
            havoc_sp=True,
        )],
        call_handler=_cc_call_handler,
    )


def _spec_ccache_trie_write_slot() -> ProofSpec:
    out_plen = z3.BitVec("tws_out_plen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", bv64(_DST_BASE), bv64(CC_TENT_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("in_path", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_DST_BASE),
            _nullable(st.regs[3], _ADDR_BASE),
            st.regs[4] == bv64(_PATH_BASE),
            z3.ULE(st.regs[5], bv64(TRIE_MAX_NIBBLES)),
            _nullable(st.regs[6], _ENT_BASE),
            z3.ULE(out_plen, bv64(TRIE_MAX_NIBBLES)),
            load_le(st.mem, bv64(_ENT_BASE), 8) == out_plen,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        dst = bv64(_DST_BASE)
        return z3.And(
            load_le(f.mem, dst + bv64(CC_TENT_OP), 8) == e.regs[1],
            load_le(f.mem, dst + bv64(CC_TENT_IS_STOR), 8) == e.regs[2],
            load_le(f.mem, dst + bv64(CC_TENT_IN_PLEN), 8) == e.regs[5],
            load_le(f.mem, dst + bv64(CC_TENT_FOUND), 8)
            == z3.If(e.regs[6] != bv64(0), bv64(1), bv64(0)),
            load_le(f.mem, dst + bv64(CC_TENT_FLAGS), 8) == bv64(CC_ENT_F_LIVE),
        )

    return ProofSpec(
        name="mako_trie_ccache_trie_write_slot",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccache_trie_read_ent() -> ProofSpec:
    out_plen = z3.BitVec("tre_out_plen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("src", bv64(_ENT_BASE), bv64(CC_TENT_SIZE), writable=False),
            MemRegion("dst", bv64(_DST_BASE), bv64(BC_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_ENT_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(out_plen, bv64(TRIE_MAX_NIBBLES)),
            load_le(st.mem, bv64(_ENT_BASE + CC_TENT_OUT_PLEN), 8) == out_plen,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return load_le(f.mem, bv64(_DST_BASE), 8) == out_plen

    return ProofSpec(
        name="mako_trie_ccache_trie_read_ent",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccache_trie_put() -> ProofSpec:
    t_cap = z3.BitVec("tp_cap", 64)
    t_len = z3.BitVec("tp_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("t_ents", bv64(_TENTS_BASE), t_cap << bv64(CC_TENT_SHIFT), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("in_path", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[3], _ADDR_BASE),
            st.regs[4] == bv64(_PATH_BASE),
            _nullable(st.regs[6], _ENT_BASE),
            z3.ULE(t_cap, _MAX_CAP),
            z3.ULE(t_len, t_cap),
            _nullable(load_le(st.mem, bv64(_CC_BASE + CC_T_ENTS), 8), _TENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_T_CAP), 8) == t_cap,
            load_le(st.mem, bv64(_CC_BASE + CC_T_LEN), 8) == t_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(
            e.regs[0] == bv64(0),
            z3.UGT(e.regs[5], bv64(TRIE_MAX_NIBBLES)),
            z3.And(e.regs[2] != bv64(0), e.regs[3] == bv64(0)),
            z3.And(e.regs[5] != bv64(0), e.regs[4] == bv64(0)),
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                z3.ULE(load_le(f.mem, bv64(_CC_BASE + CC_T_LEN), 8), t_cap),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_trie_put",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, t_len_bound=t_len,
        ),
    )


# ============================================================================
# Section 3: Hashed-account, hashed-storage, and empty-storage cache (7 fns)
# ============================================================================

def _spec_ccache_acc_find() -> ProofSpec:
    a_len = z3.BitVec("af_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=False),
            MemRegion("a_ents", bv64(_AENTS_BASE), a_len << bv64(CC_AENT_SHIFT), writable=False),
            MemRegion("key", bv64(_KEY_BASE), bv64(32), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[2], _KEY_BASE),
            z3.ULE(a_len, _MAX_CAP),
            load_le(st.mem, bv64(_CC_BASE + CC_A_ENTS), 8) == bv64(_AENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_LEN), 8) == a_len,
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
            st.regs[19] == bv64(_AENTS_BASE),
            st.regs[20] == a_len,
            st.regs[21] == e.regs[1],
            st.regs[22] == bv64(_KEY_BASE),
            z3.ULE(st.regs[23], a_len),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(-1), z3.ULT(r, a_len))

    return ProofSpec(
        name="mako_trie_ccache_acc_find",
        setup=setup, precond=precond, postcond=postcond,
        loops=[LoopInvariant(
            label=".Lccaf_loop",
            invariant=inv,
            variant=lambda e, st: a_len - st.regs[23],
            havoc_regs=_ALL_CALLER + (23, 24),
            havoc_sp=True,
        )],
        call_handler=_cc_call_handler,
    )


def _spec_ccache_acc_write_slot() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", bv64(_DST_BASE), bv64(CC_AENT_SIZE), writable=True),
            MemRegion("key", bv64(_KEY_BASE), bv64(32), writable=False),
            MemRegion("val", bv64(_VAL_BASE), bv64(HACC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_DST_BASE),
            st.regs[2] == bv64(_KEY_BASE),
            _nullable(st.regs[4], _VAL_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        dst = bv64(_DST_BASE)
        return z3.And(
            load_le(f.mem, dst + bv64(CC_AENT_OP), 8) == e.regs[1],
            load_le(f.mem, dst + bv64(CC_AENT_FOUND), 8) == e.regs[3],
            load_le(f.mem, dst + bv64(CC_AENT_FLAGS), 8) == bv64(CC_ENT_F_LIVE),
        )

    return ProofSpec(
        name="mako_trie_ccache_acc_write_slot",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccache_acc_put() -> ProofSpec:
    a_cap = z3.BitVec("ap_cap", 64)
    a_len = z3.BitVec("ap_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("a_ents", bv64(_AENTS_BASE), a_cap << bv64(CC_AENT_SHIFT), writable=True),
            MemRegion("key", bv64(_KEY_BASE), bv64(32), writable=False),
            MemRegion("val", bv64(_VAL_BASE), bv64(HACC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[2], _KEY_BASE),
            _nullable(st.regs[4], _VAL_BASE),
            z3.ULE(a_cap, _MAX_CAP),
            z3.ULE(a_len, a_cap),
            _nullable(load_le(st.mem, bv64(_CC_BASE + CC_A_ENTS), 8), _AENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_CAP), 8) == a_cap,
            load_le(st.mem, bv64(_CC_BASE + CC_A_LEN), 8) == a_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(e.regs[0] == bv64(0), e.regs[2] == bv64(0))
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                z3.ULE(load_le(f.mem, bv64(_CC_BASE + CC_A_LEN), 8), a_cap),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_acc_put",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, a_len_bound=a_len,
        ),
    )


def _spec_ccache_stor_find() -> ProofSpec:
    s_len = z3.BitVec("sf_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=False),
            MemRegion("s_ents", bv64(_SENTS_BASE), s_len << bv64(CC_SENT_SHIFT), writable=False),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("slot", bv64(_SLOT_BASE), bv64(32), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[2], _ADDR_BASE),
            _nullable(st.regs[3], _SLOT_BASE),
            z3.ULE(s_len, _MAX_CAP),
            load_le(st.mem, bv64(_CC_BASE + CC_S_ENTS), 8) == bv64(_SENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_LEN), 8) == s_len,
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
            st.regs[19] == bv64(_SENTS_BASE),
            st.regs[20] == s_len,
            st.regs[21] == e.regs[1],
            st.regs[22] == bv64(_ADDR_BASE),
            st.regs[23] == bv64(_SLOT_BASE),
            z3.ULE(st.regs[24], s_len),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(-1), z3.ULT(r, s_len))

    return ProofSpec(
        name="mako_trie_ccache_stor_find",
        setup=setup, precond=precond, postcond=postcond,
        loops=[LoopInvariant(
            label=".Lccsf_loop",
            invariant=inv,
            variant=lambda e, st: s_len - st.regs[24],
            havoc_regs=_ALL_CALLER + (24, 25),
            havoc_sp=True,
        )],
        call_handler=_cc_call_handler,
    )


def _spec_ccache_stor_write_slot() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", bv64(_DST_BASE), bv64(CC_SENT_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("slot", bv64(_SLOT_BASE), bv64(32), writable=False),
            MemRegion("val", bv64(_VAL_BASE), bv64(HSTOR_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_DST_BASE),
            st.regs[2] == bv64(_ADDR_BASE),
            st.regs[3] == bv64(_SLOT_BASE),
            _nullable(st.regs[5], _VAL_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        dst = bv64(_DST_BASE)
        return z3.And(
            load_le(f.mem, dst + bv64(CC_SENT_OP), 8) == e.regs[1],
            load_le(f.mem, dst + bv64(CC_SENT_FOUND), 8) == e.regs[4],
            load_le(f.mem, dst + bv64(CC_SENT_FLAGS), 8) == bv64(CC_ENT_F_LIVE),
        )

    return ProofSpec(
        name="mako_trie_ccache_stor_write_slot",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccache_stor_put() -> ProofSpec:
    s_cap = z3.BitVec("sp_cap", 64)
    s_len = z3.BitVec("sp_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("s_ents", bv64(_SENTS_BASE), s_cap << bv64(CC_SENT_SHIFT), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("slot", bv64(_SLOT_BASE), bv64(32), writable=False),
            MemRegion("val", bv64(_VAL_BASE), bv64(HSTOR_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[2], _ADDR_BASE),
            _nullable(st.regs[3], _SLOT_BASE),
            _nullable(st.regs[5], _VAL_BASE),
            z3.ULE(s_cap, _MAX_CAP),
            z3.ULE(s_len, s_cap),
            _nullable(load_le(st.mem, bv64(_CC_BASE + CC_S_ENTS), 8), _SENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_CAP), 8) == s_cap,
            load_le(st.mem, bv64(_CC_BASE + CC_S_LEN), 8) == s_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(e.regs[0] == bv64(0), e.regs[2] == bv64(0), e.regs[3] == bv64(0))
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                z3.ULE(load_le(f.mem, bv64(_CC_BASE + CC_S_LEN), 8), s_cap),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_stor_put",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, s_len_bound=s_len,
        ),
    )


def _spec_ccache_empty_find() -> ProofSpec:
    e_len = z3.BitVec("ef_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=False),
            MemRegion("e_ents", bv64(_EENTS_BASE), e_len << bv64(CC_EENT_SHIFT), writable=False),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
            z3.ULE(e_len, _MAX_CAP),
            load_le(st.mem, bv64(_CC_BASE + CC_E_ENTS), 8) == bv64(_EENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_E_LEN), 8) == e_len,
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
            st.regs[19] == bv64(_EENTS_BASE),
            st.regs[20] == e_len,
            st.regs[21] == bv64(_ADDR_BASE),
            z3.ULE(st.regs[22], e_len),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(-1), z3.ULT(r, e_len))

    return ProofSpec(
        name="mako_trie_ccache_empty_find",
        setup=setup, precond=precond, postcond=postcond,
        loops=[LoopInvariant(
            label=".Lccef_loop",
            invariant=inv,
            variant=lambda e, st: e_len - st.regs[22],
            havoc_regs=_ALL_CALLER + (22, 23),
            havoc_sp=True,
        )],
        call_handler=_cc_call_handler,
    )


def _spec_ccache_empty_put() -> ProofSpec:
    e_cap = z3.BitVec("ep_cap", 64)
    e_len = z3.BitVec("ep_len", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("e_ents", bv64(_EENTS_BASE), e_cap << bv64(CC_EENT_SHIFT), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CC_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
            z3.ULE(e_cap, _MAX_CAP),
            z3.ULE(e_len, e_cap),
            _nullable(load_le(st.mem, bv64(_CC_BASE + CC_E_ENTS), 8), _EENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_E_CAP), 8) == e_cap,
            load_le(st.mem, bv64(_CC_BASE + CC_E_LEN), 8) == e_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0))
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                z3.ULE(load_le(f.mem, bv64(_CC_BASE + CC_E_LEN), 8), e_cap),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccache_empty_put",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, e_len_bound=e_len,
        ),
    )


# ============================================================================
# Section 4: Block-bound MakoCursorFactory (6 fns)
# ============================================================================

def _spec_cfac_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[5], _CC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        fac, blk, bc, hb, ho, cc = (
            e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
        )
        cc_blk = load_le(e.mem, bv64(_CC_BASE + CC_TARGET_BLK), 8)
        cc_bnd = load_le(e.mem, bv64(_CC_BASE + CC_BOUND), 8)
        cross = z3.And(cc != bv64(0), cc_bnd != bv64(0), cc_blk != blk)
        invalid = z3.Or(
            fac == bv64(0), z3.And(bc == bv64(0), hb == bv64(0), ho == bv64(0)), cross,
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_FAC_BASE + CFAC_TARGET_BLK), 8) == blk,
                load_le(f.mem, bv64(_FAC_BASE + CFAC_BCACHE), 8) == bc,
                load_le(f.mem, bv64(_FAC_BASE + CFAC_HBASE), 8) == hb,
                load_le(f.mem, bv64(_FAC_BASE + CFAC_HOVERLAY), 8) == ho,
                load_le(f.mem, bv64(_FAC_BASE + CFAC_CACHE), 8) == cc,
                load_le(f.mem, bv64(_FAC_BASE + CFAC_OPENED), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_cfac_init",
        setup=setup, precond=precond, postcond=postcond,
    )


def _spec_cfac_bind_history() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("th", bv64(_TH_BASE), bv64(THIST_SIZE), writable=False),
            MemRegion("bc", bv64(_BC_BASE), bv64(BC_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[1], _TH_BASE),
            _nullable(st.regs[3], _BC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(
            r == bv64(MAKO_OK),
            r == bv64(MAKO_ERR_INVALID),
            r == bv64(MAKO_ERR_BOUNDS),
            r == bv64(MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_cfac_bind_history",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_cfac_account_trie_cursor() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("out", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("bc", bv64(_BC_BASE), bv64(BC_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[1], _CUR_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_BCACHE), 8), _BC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        flags = load_le(e.mem, bv64(_FAC_BASE + CFAC_FLAGS), 8)
        bc = load_le(e.mem, bv64(_FAC_BASE + CFAC_BCACHE), 8)
        invalid = z3.Or(
            e.regs[0] == bv64(0), e.regs[1] == bv64(0),
            (flags & bv64(CFAC_F_HAS_TRIE)) == bv64(0), bc == bv64(0),
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HITS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_MISSES), 8) == bv64(0),
                load_le(f.mem, bv64(_FAC_BASE + CFAC_OPENED), 8)
                == load_le(e.mem, bv64(_FAC_BASE + CFAC_OPENED), 8) + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_cfac_account_trie_cursor",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_cfac_storage_trie_cursor() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("bc", bv64(_BC_BASE), bv64(BC_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
            _nullable(st.regs[2], _CUR_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_BCACHE), 8), _BC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        flags = load_le(e.mem, bv64(_FAC_BASE + CFAC_FLAGS), 8)
        bc = load_le(e.mem, bv64(_FAC_BASE + CFAC_BCACHE), 8)
        invalid = z3.Or(
            e.regs[0] == bv64(0), e.regs[1] == bv64(0), e.regs[2] == bv64(0),
            (flags & bv64(CFAC_F_HAS_TRIE)) == bv64(0), bc == bv64(0),
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == bv64(0),
                load_le(f.mem, bv64(_FAC_BASE + CFAC_OPENED), 8)
                == load_le(e.mem, bv64(_FAC_BASE + CFAC_OPENED), 8) + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_cfac_storage_trie_cursor",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_cfac_hashed_account_cursor() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("out", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True),
            MemRegion("hb", bv64(_HB_BASE), bv64(HSTATE_SIZE), writable=False),
            MemRegion("ho", bv64(_HO_BASE), bv64(HSTATE_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[1], _CUR_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_HBASE), 8), _HB_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_HOVERLAY), 8), _HO_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        flags = load_le(e.mem, bv64(_FAC_BASE + CFAC_FLAGS), 8)
        invalid = z3.Or(
            e.regs[0] == bv64(0), e.regs[1] == bv64(0),
            (flags & bv64(CFAC_F_HAS_HASHED)) == bv64(0),
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHACUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CHACUR_PEND_OP), 8) == bv64(0),
                load_le(f.mem, bv64(_FAC_BASE + CFAC_OPENED), 8)
                == load_le(e.mem, bv64(_FAC_BASE + CFAC_OPENED), 8) + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_cfac_hashed_account_cursor",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_cfac_hashed_storage_cursor() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("fac", bv64(_FAC_BASE), bv64(CFAC_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("hb", bv64(_HB_BASE), bv64(HSTATE_SIZE), writable=False),
            MemRegion("ho", bv64(_HO_BASE), bv64(HSTATE_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _FAC_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
            _nullable(st.regs[2], _CUR_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_HBASE), 8), _HB_BASE),
            _nullable(load_le(st.mem, bv64(_FAC_BASE + CFAC_HOVERLAY), 8), _HO_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        flags = load_le(e.mem, bv64(_FAC_BASE + CFAC_FLAGS), 8)
        invalid = z3.Or(
            e.regs[0] == bv64(0), e.regs[1] == bv64(0), e.regs[2] == bv64(0),
            (flags & bv64(CFAC_F_HAS_HASHED)) == bv64(0),
        )
        return z3.If(
            invalid,
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_PEND_OP), 8) == bv64(0),
                load_le(f.mem, bv64(_FAC_BASE + CFAC_OPENED), 8)
                == load_le(e.mem, bv64(_FAC_BASE + CFAC_OPENED), 8) + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_cfac_hashed_storage_cursor",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


# ============================================================================
# Section 5: MakoCachedTrieCursor (12 fns)
# ============================================================================

def _spec_ccur_trie_sync() -> ProofSpec:
    pplen = z3.BitVec("cts_pplen", 64)

    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            z3.ULE(pplen, bv64(TRIE_MAX_NIBBLES)),
            load_le(st.mem, bv64(_CUR_BASE + CTCUR_PEND_PLEN), 8) == pplen,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.If(
            e.regs[0] == bv64(0),
            r == bv64(MAKO_ERR_INVALID),
            z3.And(
                z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_sync",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_trie_set_pos() -> ProofSpec:
    plen = z3.BitVec("ctsp_plen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[2] == bv64(_ENT_BASE),
            z3.ULE(plen, bv64(TRIE_MAX_NIBBLES)),
            load_le(st.mem, bv64(_ENT_BASE), 8) == plen,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[1] == bv64(0),
            z3.And(
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_POS_PLEN), 8) == bv64(0),
            ),
            z3.And(
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(1),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_POS_PLEN), 8) == plen,
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_set_pos",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_trie_apply_hit() -> ProofSpec:
    found = z3.BitVec("ctah_found", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("hit", bv64(_ENT_BASE), bv64(CC_TENT_SIZE), writable=False),
            MemRegion("pp", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_ENT_BASE),
            st.regs[3] == bv64(_PATH_BASE),
            z3.ULE(st.regs[4], bv64(TRIE_MAX_NIBBLES)),
            st.regs[5] == bv64(_OUT_BASE),
            z3.Or(found == bv64(0), found == bv64(1)),
            load_le(st.mem, bv64(_ENT_BASE + CC_TENT_FOUND), 8) == found,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.And(
            f.regs[0] == found,
            load_le(f.mem, bv64(_CUR_BASE + CTCUR_HITS), 8)
            == load_le(e.mem, bv64(_CUR_BASE + CTCUR_HITS), 8) + bv64(1),
            load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == e.regs[2],
            load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_PLEN), 8) == e.regs[4],
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_apply_hit",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_trie_seek_op() -> ProofSpec:
    t_len = z3.BitVec("ctso_tlen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("path", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("t_ents", bv64(_TENTS_BASE), t_len << bv64(CC_TENT_SHIFT), writable=False),
            MemRegion("bc_ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            st.regs[2] == bv64(_PATH_BASE),
            _nullable(st.regs[4], _OUT_BASE),
            z3.ULE(t_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CTCUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_T_ENTS), 8) == bv64(_TENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_T_LEN), 8) == t_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(
            e.regs[0] == bv64(0), e.regs[4] == bv64(0),
            z3.UGT(e.regs[3], bv64(TRIE_MAX_NIBBLES)),
        )
        r = f.regs[0]
        return z3.If(
            invalid,
            r == bv64(MAKO_ERR_INVALID),
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_seek_op",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, bcache_ent_ptr=bv64(_ENT_BASE), t_len_bound=t_len,
        ),
    )


def _make_trie_seek_wrapper_spec(name: str) -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("path", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            st.regs[1] == bv64(_PATH_BASE),
            _nullable(st.regs[3], _OUT_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))

    return ProofSpec(
        name=name,
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_trie_next_unpos() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
            MemRegion("bc_ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_OUT_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID))

    return ProofSpec(
        name="mako_trie_ccur_trie_next_unpos",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, bcache_ent_ptr=bv64(_ENT_BASE),
        ),
    )


def _spec_ccur_trie_next_miss() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("opath", bv64(_PATH_BASE), bv64(TRIE_MAX_NIBBLES), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
            MemRegion("bc_ent", bv64(_ENT_BASE), bv64(BC_ENT_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_CC_BASE),
            st.regs[3] == bv64(_PATH_BASE),
            z3.ULE(st.regs[4], bv64(TRIE_MAX_NIBBLES)),
            st.regs[6] == bv64(_OUT_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.And(
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)),
            load_le(f.mem, bv64(_CUR_BASE + CTCUR_MISSES), 8)
            == load_le(e.mem, bv64(_CUR_BASE + CTCUR_MISSES), 8) + bv64(1),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_next_miss",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, bcache_ent_ptr=bv64(_ENT_BASE),
        ),
    )


def _spec_ccur_trie_next() -> ProofSpec:
    t_len = z3.BitVec("ctn_tlen", 64)
    plen = z3.BitVec("ctn_plen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(BC_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("t_ents", bv64(_TENTS_BASE), t_len << bv64(CC_TENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _OUT_BASE),
            z3.ULE(t_len, _MAX_CAP),
            z3.ULE(plen, bv64(TRIE_MAX_NIBBLES)),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CTCUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CUR_BASE + CTCUR_POS_PLEN), 8) == plen,
            load_le(st.mem, bv64(_CC_BASE + CC_T_ENTS), 8) == bv64(_TENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_T_LEN), 8) == t_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.If(
            z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
            r == bv64(MAKO_ERR_INVALID),
            z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_INVALID)),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_next",
        setup=setup, precond=precond, postcond=postcond,
        stack_limit=320,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, t_len_bound=t_len,
        ),
    )


def _spec_ccur_trie_reset() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CUR_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + TCUR_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_POS_PLEN), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_PLEN), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_reset",
        setup=setup, precond=precond, postcond=postcond,
    )


def _spec_ccur_trie_set_addr() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CTCUR_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
            MemRegion("bc", bv64(_BC_BASE), bv64(BC_SIZE), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
            load_le(st.mem, bv64(_CUR_BASE + TCUR_CACHE), 8) == bv64(_BC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CTCUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_trie_set_addr",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _make_cursor_flush_spec(
    name: str, cur_sz: int, off_cache: int, off_hits: int, off_misses: int,
) -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(cur_sz), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + off_cache), 8), _CC_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        cc = load_le(e.mem, bv64(_CUR_BASE + off_cache), 8)
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                z3.Implies(cc != bv64(0), z3.And(
                    load_le(f.mem, bv64(_CUR_BASE + off_hits), 8) == bv64(0),
                    load_le(f.mem, bv64(_CUR_BASE + off_misses), 8) == bv64(0),
                )),
            ),
        )

    return ProofSpec(
        name=name,
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


# ============================================================================
# Section 6: MakoCachedHashedAccCursor (7 fns)
# ============================================================================

def _spec_ccur_hacc_sync() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CUR_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHACUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_hacc_sync",
        setup=setup, precond=precond, postcond=postcond,
        stack_limit=320,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hacc_apply_hit() -> ProofSpec:
    found = z3.BitVec("chah_found", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True),
            MemRegion("hit", bv64(_ENT_BASE), bv64(CC_AENT_SIZE), writable=False),
            MemRegion("pkey", bv64(_KEY_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(HACC_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_ENT_BASE),
            st.regs[3] == bv64(_KEY_BASE),
            st.regs[4] == bv64(_OUT_BASE),
            z3.Or(found == bv64(0), found == bv64(1)),
            load_le(st.mem, bv64(_ENT_BASE + CC_AENT_FOUND), 8) == found,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.And(
            f.regs[0] == found,
            load_le(f.mem, bv64(_CUR_BASE + CHACUR_HITS), 8)
            == load_le(e.mem, bv64(_CUR_BASE + CHACUR_HITS), 8) + bv64(1),
            load_le(f.mem, bv64(_CUR_BASE + CHACUR_HAS_POS), 8) == found,
            load_le(f.mem, bv64(_CUR_BASE + CHACUR_PEND_OP), 8) == e.regs[2],
        )

    return ProofSpec(
        name="mako_trie_ccur_hacc_apply_hit",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hacc_seek() -> ProofSpec:
    a_len = z3.BitVec("chas_alen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True),
            MemRegion("key", bv64(_KEY_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(HACC_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("a_ents", bv64(_AENTS_BASE), a_len << bv64(CC_AENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _KEY_BASE),
            _nullable(st.regs[2], _OUT_BASE),
            z3.ULE(a_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CHACUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_ENTS), 8) == bv64(_AENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_LEN), 8) == a_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0), e.regs[2] == bv64(0))
        r = f.regs[0]
        return z3.If(invalid, r == bv64(MAKO_ERR_INVALID), z3.Or(r == bv64(0), r == bv64(1)))

    return ProofSpec(
        name="mako_trie_ccur_hacc_seek",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, a_len_bound=a_len,
        ),
    )


def _spec_ccur_hacc_next_unpos() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(HACC_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_OUT_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.And(
            z3.Or(r == bv64(0), r == bv64(1)),
            load_le(f.mem, bv64(_CUR_BASE + CHACUR_HAS_POS), 8) == r,
        )

    return ProofSpec(
        name="mako_trie_ccur_hacc_next_unpos",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hacc_next() -> ProofSpec:
    a_len = z3.BitVec("chan_alen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(HACC_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("a_ents", bv64(_AENTS_BASE), a_len << bv64(CC_AENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _OUT_BASE),
            z3.ULE(a_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CHACUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_ENTS), 8) == bv64(_AENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_A_LEN), 8) == a_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.If(
            z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
            r == bv64(MAKO_ERR_INVALID),
            z3.Or(r == bv64(0), r == bv64(1)),
        )

    return ProofSpec(
        name="mako_trie_ccur_hacc_next",
        setup=setup, precond=precond, postcond=postcond,
        stack_limit=384,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, a_len_bound=a_len,
        ),
    )


def _spec_ccur_hacc_reset() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CHACUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CUR_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHACUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CHACUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_hacc_reset",
        setup=setup, precond=precond, postcond=postcond,
    )


# ============================================================================
# Section 7: MakoCachedHashedStorCursor (9 fns)
# ============================================================================

def _spec_ccur_hstor_sync() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CUR_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_sync",
        setup=setup, precond=precond, postcond=postcond,
        stack_limit=320,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hstor_apply_hit() -> ProofSpec:
    found = z3.BitVec("chsh_found", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("hit", bv64(_ENT_BASE), bv64(CC_SENT_SIZE), writable=False),
            MemRegion("pslot", bv64(_SLOT_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(HSTOR_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_ENT_BASE),
            st.regs[3] == bv64(_SLOT_BASE),
            st.regs[4] == bv64(_OUT_BASE),
            z3.Or(found == bv64(0), found == bv64(1)),
            load_le(st.mem, bv64(_ENT_BASE + CC_SENT_FOUND), 8) == found,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.And(
            f.regs[0] == found,
            load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HITS), 8)
            == load_le(e.mem, bv64(_CUR_BASE + CHSCUR_HITS), 8) + bv64(1),
            load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HAS_POS), 8) == found,
            load_le(f.mem, bv64(_CUR_BASE + CHSCUR_PEND_OP), 8) == e.regs[2],
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_apply_hit",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hstor_seek() -> ProofSpec:
    s_len = z3.BitVec("chss_slen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("slot", bv64(_SLOT_BASE), bv64(32), writable=False),
            MemRegion("out", bv64(_OUT_BASE), bv64(HSTOR_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("s_ents", bv64(_SENTS_BASE), s_len << bv64(CC_SENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _SLOT_BASE),
            _nullable(st.regs[2], _OUT_BASE),
            z3.ULE(s_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CHSCUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_ENTS), 8) == bv64(_SENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_LEN), 8) == s_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        invalid = z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0), e.regs[2] == bv64(0))
        r = f.regs[0]
        return z3.If(invalid, r == bv64(MAKO_ERR_INVALID), z3.Or(r == bv64(0), r == bv64(1)))

    return ProofSpec(
        name="mako_trie_ccur_hstor_seek",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, s_len_bound=s_len,
        ),
    )


def _spec_ccur_hstor_next_unpos() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(HSTOR_ENT_SIZE), writable=True),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[0] == bv64(_CUR_BASE),
            st.regs[1] == bv64(_OUT_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.And(
            z3.Or(r == bv64(0), r == bv64(1)),
            load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HAS_POS), 8) == r,
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_next_unpos",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hstor_next() -> ProofSpec:
    s_len = z3.BitVec("chsn_slen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("out", bv64(_OUT_BASE), bv64(HSTOR_ENT_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("s_ents", bv64(_SENTS_BASE), s_len << bv64(CC_SENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _OUT_BASE),
            z3.ULE(s_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CHSCUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_ENTS), 8) == bv64(_SENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_S_LEN), 8) == s_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        return z3.If(
            z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
            r == bv64(MAKO_ERR_INVALID),
            z3.Or(r == bv64(0), r == bv64(1)),
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_next",
        setup=setup, precond=precond, postcond=postcond,
        stack_limit=384,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, s_len_bound=s_len,
        ),
    )


def _spec_ccur_hstor_is_empty() -> ProofSpec:
    e_len = z3.BitVec("chse_elen", 64)

    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("cc", bv64(_CC_BASE), bv64(CC_SIZE), writable=True),
            MemRegion("e_ents", bv64(_EENTS_BASE), e_len << bv64(CC_EENT_SHIFT), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            z3.ULE(e_len, _MAX_CAP),
            _nullable(load_le(st.mem, bv64(_CUR_BASE + CHSCUR_CACHE), 8), _CC_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_E_ENTS), 8) == bv64(_EENTS_BASE),
            load_le(st.mem, bv64(_CC_BASE + CC_E_LEN), 8) == e_len,
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        r = f.regs[0]
        hit_inc = (
            load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HITS), 8)
            == load_le(e.mem, bv64(_CUR_BASE + CHSCUR_HITS), 8) + bv64(1)
        )
        return z3.If(
            e.regs[0] == bv64(0),
            r == bv64(MAKO_ERR_INVALID),
            z3.Or(r == bv64(0), r == bv64(1), hit_inc),
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_is_empty",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=lambda st, tgt, obs: _cc_call_handler(
            st, tgt, obs, e_len_bound=e_len,
        ),
    )


def _spec_ccur_hstor_set_addr() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True),
            MemRegion("addr", bv64(_ADDR_BASE), bv64(32), writable=False),
        ])

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            _nullable(st.regs[0], _CUR_BASE),
            _nullable(st.regs[1], _ADDR_BASE),
        )

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            z3.Or(e.regs[0] == bv64(0), e.regs[1] == bv64(0)),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_set_addr",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


def _spec_ccur_hstor_reset() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("cur", bv64(_CUR_BASE), bv64(CHSCUR_SIZE), writable=True))

    def precond(st: SymState) -> z3.BoolRef:
        return _nullable(st.regs[0], _CUR_BASE)

    def postcond(e: SymState, f: SymState) -> z3.BoolRef:
        return z3.If(
            e.regs[0] == bv64(0),
            f.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(
                f.regs[0] == bv64(MAKO_OK),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_HAS_POS), 8) == bv64(0),
                load_le(f.mem, bv64(_CUR_BASE + CHSCUR_PEND_OP), 8) == bv64(0),
            ),
        )

    return ProofSpec(
        name="mako_trie_ccur_hstor_reset",
        setup=setup, precond=precond, postcond=postcond,
        call_handler=_cc_call_handler,
    )


# ============================================================================
# Register all 53 specifications
# ============================================================================

for _spec in [
    # Section 1 (7)
    _spec_ccache_init(),
    _make_bind_buf_spec(
        "mako_trie_ccache_bind_trie_buf", CC_T_ENTS, CC_T_CAP, CC_T_LEN, CC_T_EVICT,
    ),
    _make_bind_buf_spec(
        "mako_trie_ccache_bind_acc_buf", CC_A_ENTS, CC_A_CAP, CC_A_LEN, CC_A_EVICT,
    ),
    _make_bind_buf_spec(
        "mako_trie_ccache_bind_stor_buf", CC_S_ENTS, CC_S_CAP, CC_S_LEN, CC_S_EVICT,
    ),
    _make_bind_buf_spec(
        "mako_trie_ccache_bind_empty_buf", CC_E_ENTS, CC_E_CAP, CC_E_LEN, CC_E_EVICT,
    ),
    _spec_ccache_reset(),
    _spec_ccache_flush_counts(),
    # Section 2 (4)
    _spec_ccache_trie_find(),
    _spec_ccache_trie_write_slot(),
    _spec_ccache_trie_read_ent(),
    _spec_ccache_trie_put(),
    # Section 3 (7)
    _spec_ccache_acc_find(),
    _spec_ccache_acc_write_slot(),
    _spec_ccache_acc_put(),
    _spec_ccache_stor_find(),
    _spec_ccache_stor_write_slot(),
    _spec_ccache_stor_put(),
    _spec_ccache_empty_find(),
    _spec_ccache_empty_put(),
    # Section 4 (6)
    _spec_cfac_init(),
    _spec_cfac_bind_history(),
    _spec_cfac_account_trie_cursor(),
    _spec_cfac_storage_trie_cursor(),
    _spec_cfac_hashed_account_cursor(),
    _spec_cfac_hashed_storage_cursor(),
    # Section 5 (12)
    _spec_ccur_trie_sync(),
    _spec_ccur_trie_set_pos(),
    _spec_ccur_trie_apply_hit(),
    _spec_ccur_trie_seek_op(),
    _make_trie_seek_wrapper_spec("mako_trie_ccur_trie_seek"),
    _make_trie_seek_wrapper_spec("mako_trie_ccur_trie_seek_exact"),
    _spec_ccur_trie_next_unpos(),
    _spec_ccur_trie_next_miss(),
    _spec_ccur_trie_next(),
    _spec_ccur_trie_reset(),
    _spec_ccur_trie_set_addr(),
    _make_cursor_flush_spec(
        "mako_trie_ccur_trie_flush", CTCUR_SIZE, CTCUR_CACHE, CTCUR_HITS, CTCUR_MISSES,
    ),
    # Section 6 (7)
    _spec_ccur_hacc_sync(),
    _spec_ccur_hacc_apply_hit(),
    _spec_ccur_hacc_seek(),
    _spec_ccur_hacc_next_unpos(),
    _spec_ccur_hacc_next(),
    _spec_ccur_hacc_reset(),
    _make_cursor_flush_spec(
        "mako_trie_ccur_hacc_flush", CHACUR_SIZE, CHACUR_CACHE, CHACUR_HITS, CHACUR_MISSES,
    ),
    # Section 7 (9)
    _spec_ccur_hstor_sync(),
    _spec_ccur_hstor_apply_hit(),
    _spec_ccur_hstor_seek(),
    _spec_ccur_hstor_next_unpos(),
    _spec_ccur_hstor_next(),
    _spec_ccur_hstor_is_empty(),
    _spec_ccur_hstor_set_addr(),
    _spec_ccur_hstor_reset(),
    _make_cursor_flush_spec(
        "mako_trie_ccur_hstor_flush", CHSCUR_SIZE, CHSCUR_CACHE, CHSCUR_HITS, CHSCUR_MISSES,
    ),
]:
    register_spec(_spec)
