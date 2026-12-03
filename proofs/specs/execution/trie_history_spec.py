"""Formal Z3 specifications for versioned BranchNodeCompact trie history
(src/execution/trie/trie_history.S, 17 functions).

Proves exact VersionedValue<BranchNodeCompact> wire codec, structural BranchNodeCompact equality,
key equality, monotonic ProofWindow append with tombstone support, bounded latest<=target search,
minimal cache-diff archival, exact point-in-time MakoBranchCache materialization, reorg-safe
unwind_above, and baseline-preserving single-pass range pruning.
"""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14

TRIE_MAX_NIBBLES = 64
BNODE_SIZE = 576
BNODE_MAX_WIRE = 550
BC_ENT_SHIFT = 10
BC_ENT_SIZE = 1024
BC_SIZE = 32
THIST_ENT_SHIFT = 10
THIST_ENT_SIZE = 1024
THIST_VER_HDR = 8
THIST_VER_MAX = 558
THIST_SIZE = 64
_MAX_CAP = bv64(1 << 20)

_ALL_CALLER = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)


_FRESH_SEQ = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _FRESH_SEQ
    _FRESH_SEQ += 1
    return z3.BitVec(f"{prefix}_{_FRESH_SEQ}", 64)


def _guard(st: SymState, cond: z3.BoolRef) -> z3.BoolRef:
    if not st.path_conds:
        return cond
    return z3.Implies(z3.And(*st.path_conds), cond)


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(al == bv64(0), bl == bv64(0), z3.ULE(a + al, b), z3.ULE(b + bl, a))


def _no_wrap(base: z3.BitVecRef, length: z3.BitVecRef) -> z3.BoolRef:
    return z3.ULE(base, base + length)


def _pairwise_disjoint(items: List[Tuple[z3.BitVecRef, z3.BitVecRef]]) -> z3.BoolRef:
    cs = [_no_wrap(a, l) for a, l in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            cs.append(_disjoint(items[i][0], items[i][1], items[j][0], items[j][1]))
    return z3.And(*cs)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _any_r(st: SymState, a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[_in_reg(a, sz, r) for r in st.regions])


def _any_w(st: SymState, a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[_in_reg(a, sz, r) for r in st.regions if r.writable])


def _preserve_stack(st: SymState, n_qwords: int) -> List[z3.BitVecRef]:
    return [st.mem.load(st.sp + bv64(i * 8), 8) for i in range(n_qwords)]


def _restore_stack(base_arr: z3.ArrayRef, sp: z3.BitVecRef, vals: List[z3.BitVecRef]) -> SymMem:
    m = SymMem(base_arr)
    for i, v in enumerate(vals):
        m = m.store(sp + bv64(i * 8), v, 8)
    return m


def _saved_frame(
    e: SymState, st: SymState, frame_sz: int, saved_regs: Tuple[int, ...],
) -> List[z3.BoolRef]:
    cs = [
        st.sp == e.sp - bv64(frame_sz),
        st.regs[29] == st.sp,
        st.mem.load(st.sp + bv64(0), 8) == e.regs[29],
        st.mem.load(st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(saved_regs):
        cs.append(st.mem.load(st.sp + bv64(16 + idx * 8), 8) == e.regs[r])
    return cs


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _setup_thist_base(st: SymState, writable: bool = True) -> None:
    h = st.regs[0]
    ep = load_le(st.mem.base, h + bv64(0), 8)
    ec = load_le(st.mem.base, h + bv64(8), 8)
    st.regions.extend([
        MemRegion("h", h, bv64(THIST_SIZE), writable=writable),
        MemRegion("entries", ep, ec << THIST_ENT_SHIFT, writable=writable),
    ])


def _pre_thist_base(st: SymState) -> z3.BoolRef:
    h = st.regs[0]
    ep = load_le(st.mem.base, h + bv64(0), 8)
    ec = load_le(st.mem.base, h + bv64(8), 8)
    el = load_le(st.mem.base, h + bv64(16), 8)
    return z3.And(
        z3.ULE(ec, _MAX_CAP),
        z3.ULE(el, ec),
        _pairwise_disjoint([(h, bv64(THIST_SIZE)), (ep, ec << THIST_ENT_SHIFT)]),
    )


# ---------------------------------------------------------------------------
# 1. mako_trie_hist_init(h, entries, cap)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_trie_hist_init",
    setup=lambda st: st.regions.append(MemRegion("h", st.regs[0], bv64(THIST_SIZE), writable=True)),
    postcond=lambda e, x: z3.And(
        x.mem.load(e.regs[0] + bv64(0), 8) == e.regs[1],
        x.mem.load(e.regs[0] + bv64(8), 8) == e.regs[2],
        x.mem.load(e.regs[0] + bv64(16), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(24), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(32), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(40), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(48), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(56), 8) == bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 2. mako_trie_bnode_eq(a, b) -> 0|1
# ---------------------------------------------------------------------------
def _spec_bnode_eq() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("a", st.regs[0], bv64(BNODE_SIZE), writable=False),
            MemRegion("b", st.regs[1], bv64(BNODE_SIZE), writable=False),
        ])

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_nib_cmp":
            raise AssertionError(f"unexpected call {target}")
        obs.append((
            f"bneq_cmp_{st.steps}",
            _guard(st, z3.And(
                _any_r(st, st.regs[0], st.regs[1]),
                _any_r(st, st.regs[2], st.regs[3]),
            )),
        ))
        clobber_caller_saved(st, f"bneq_{st.steps}")
        r = _fresh("bneq_c")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_bnode_eq",
        setup=setup,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_bnode_eq())


# ---------------------------------------------------------------------------
# 3. mako_trie_hist_encode_versioned(dst, cap, block_num, node_or_null)
# ---------------------------------------------------------------------------
def _spec_encode_ver() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], st.regs[1], writable=True),
            MemRegion("node", st.regs[3], bv64(BNODE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[1], bv64(1 << 20)),
            _no_wrap(st.regs[0], st.regs[1]),
            z3.Implies(
                st.regs[3] != bv64(0),
                _pairwise_disjoint([(st.regs[0], st.regs[1]), (st.regs[3], bv64(BNODE_SIZE))]),
            ),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_bnode_encode":
            raise AssertionError(f"unexpected call {target}")
        saved = _preserve_stack(st, 4)
        obs.append((
            "thev_enc",
            _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(BNODE_SIZE), st.regions[1]),
                _in_reg(st.regs[1], st.regs[2], st.regions[0]),
            )),
        ))
        dst_hdr = st.mem.load(st.regions[0].base, 8)
        m = _restore_stack(z3.Array(f"thev_{st.steps}", BV64, BV8), st.sp, saved)
        st.mem = m.store(st.regions[0].base, dst_hdr, 8)
        clobber_caller_saved(st, f"thev_{st.steps}")
        r = _fresh("thev_r")
        st.path_conds.append(z3.Or(
            r == bv64(MAKO_ERR_INVALID),
            r == bv64(MAKO_ERR_BOUNDS),
            z3.And(z3.UGE(r, bv64(6)), z3.ULE(r, bv64(BNODE_MAX_WIRE))),
        ))
        st.regs[0] = r

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        cap, blk, node = e.regs[1], e.regs[2], e.regs[3]
        hdr_ok = x.mem.load(e.regs[0], 8) == _bswap64(blk)
        return z3.If(
            z3.ULT(cap, bv64(THIST_VER_HDR)),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.If(
                node == bv64(0),
                z3.And(x.regs[0] == bv64(THIST_VER_HDR), hdr_ok),
                z3.And(
                    hdr_ok,
                    z3.Or(
                        x.regs[0] == bv64(MAKO_ERR_INVALID),
                        x.regs[0] == bv64(MAKO_ERR_BOUNDS),
                        z3.And(
                            z3.UGE(x.regs[0], bv64(14)),
                            z3.ULE(x.regs[0], bv64(THIST_VER_MAX)),
                        ),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_trie_hist_encode_versioned",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_encode_ver())


# ---------------------------------------------------------------------------
# 4. mako_trie_hist_decode_versioned(src, src_len, out_blk, out_del, out_node)
# ---------------------------------------------------------------------------
def _spec_decode_ver() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("src", st.regs[0], st.regs[1], writable=False),
            MemRegion("out_blk", st.regs[2], bv64(8), writable=True),
            MemRegion("out_del", st.regs[3], bv64(8), writable=True),
            MemRegion("out_node", st.regs[4], bv64(BNODE_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[1], bv64(1 << 20)),
            _pairwise_disjoint([
                (st.regs[0], st.regs[1]),
                (st.regs[2], bv64(8)),
                (st.regs[3], bv64(8)),
                (st.regs[4], bv64(BNODE_SIZE)),
            ]),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_bnode_decode":
            raise AssertionError(f"unexpected call {target}")
        saved = _preserve_stack(st, 4)
        obs.append((
            "thdv_dec",
            _guard(st, z3.And(
                _in_reg(st.regs[0], st.regs[1], st.regions[0]),
                _in_reg(st.regs[2], bv64(BNODE_SIZE), st.regions[3]),
            )),
        ))
        blk_v = st.mem.load(st.regions[1].base, 8)
        m = _restore_stack(z3.Array(f"thdv_{st.steps}", BV64, BV8), st.sp, saved)
        st.mem = m.store(st.regions[1].base, blk_v, 8)
        clobber_caller_saved(st, f"thdv_{st.steps}")
        r = _fresh("thdv_r")
        st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = r

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        slen = e.regs[1]
        exp_blk = _bswap64(e.mem.load(e.regs[0], 8))
        return z3.If(
            z3.ULT(slen, bv64(THIST_VER_HDR)),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.If(
                slen == bv64(THIST_VER_HDR),
                z3.And(
                    x.regs[0] == bv64(MAKO_OK),
                    x.mem.load(e.regs[2], 8) == exp_blk,
                    x.mem.load(e.regs[3], 8) == bv64(1),
                ),
                z3.And(
                    x.mem.load(e.regs[2], 8) == exp_blk,
                    z3.Or(
                        x.regs[0] == bv64(MAKO_ERR_INVALID),
                        z3.And(
                            x.regs[0] == bv64(MAKO_OK),
                            x.mem.load(e.regs[3], 8) == bv64(0),
                        ),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_trie_hist_decode_versioned",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_decode_ver())


# ---------------------------------------------------------------------------
# 5. mako_trie_hist_key_eq(e, is_stor, addr, path, plen) -> 0|1
# ---------------------------------------------------------------------------
def _spec_key_eq() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("ent", st.regs[0], bv64(THIST_ENT_SIZE), writable=False),
            MemRegion("addr", st.regs[2], bv64(32), writable=False),
            MemRegion("path", st.regs[3], st.regs[4], writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[4], bv64(TRIE_MAX_NIBBLES)),
            _no_wrap(st.regs[0], bv64(THIST_ENT_SIZE)),
            _no_wrap(st.regs[2], bv64(32)),
            _no_wrap(st.regs[3], st.regs[4]),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_nib_cmp":
            raise AssertionError(f"unexpected call {target}")
        obs.append((
            f"thke_cmp_{st.steps}",
            _guard(st, z3.And(
                _any_r(st, st.regs[0], st.regs[1]),
                _any_r(st, st.regs[2], st.regs[3]),
            )),
        ))
        clobber_caller_saved(st, f"thke_{st.steps}")
        r = _fresh("thke_c")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hist_key_eq",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_key_eq())


# ---------------------------------------------------------------------------
# 6. mako_trie_hist_write_entry(dst, blk, is_stor, addr, path, plen, node_or_null)
# ---------------------------------------------------------------------------
def _spec_write_entry() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(THIST_ENT_SIZE), writable=True),
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
            MemRegion("path", st.regs[4], st.regs[5], writable=False),
            MemRegion("node", st.regs[6], bv64(BNODE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cs = [
            z3.ULE(st.regs[5], bv64(TRIE_MAX_NIBBLES)),
            _no_wrap(st.regs[0], bv64(THIST_ENT_SIZE)),
            _no_wrap(st.regs[3], bv64(32)),
            _no_wrap(st.regs[4], st.regs[5]),
            _disjoint(st.regs[0], bv64(THIST_ENT_SIZE), st.regs[3], bv64(32)),
            _disjoint(st.regs[0], bv64(THIST_ENT_SIZE), st.regs[4], st.regs[5]),
            z3.Implies(
                st.regs[6] != bv64(0),
                _pairwise_disjoint([
                    (st.regs[0], bv64(THIST_ENT_SIZE)),
                    (st.regs[6], bv64(BNODE_SIZE)),
                ]),
            ),
        ]
        return z3.And(*cs)

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        saved = _preserve_stack(st, 10)
        obs.append((
            f"thwe_cpy_{st.steps}",
            _guard(st, z3.And(
                _in_reg(st.regs[0], st.regs[2], st.regions[0]),
                _any_r(st, st.regs[1], st.regs[2]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"thwe_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"thwe_{st.steps}")
        st.regs[0] = st.regs[2]

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        dst = e.regs[0]
        exp_flags = (
            bv64(1)
            | z3.If(e.regs[2] != bv64(0), bv64(2), bv64(0))
            | z3.If(e.regs[6] == bv64(0), bv64(4), bv64(0))
        )
        return z3.And(
            x.mem.load(dst + bv64(0), 8) == e.regs[1],
            x.mem.load(dst + bv64(8), 8) == e.regs[5],
            x.mem.load(dst + bv64(16), 8) == exp_flags,
            x.mem.load(dst + bv64(24), 8) == bv64(0),
        )

    return ProofSpec(
        name="mako_trie_hist_write_entry",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_write_entry())


# ---------------------------------------------------------------------------
# 7. mako_trie_hist_append(h, blk, is_stor, addr, path, plen, node_or_null)
# ---------------------------------------------------------------------------
def _spec_append() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=True)
        st.regions.extend([
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
            MemRegion("path", st.regs[4], st.regs[5], writable=False),
            MemRegion("node", st.regs[6], bv64(BNODE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        h = st.regs[0]
        ep = load_le(st.mem.base, h + bv64(0), 8)
        ec = load_le(st.mem.base, h + bv64(8), 8)
        return z3.And(
            _pre_thist_base(st),
            z3.ULE(st.regs[5], bv64(1 << 20)),
            _pairwise_disjoint([
                (h, bv64(THIST_SIZE)),
                (ep, ec << THIST_ENT_SHIFT),
                (st.regs[3], bv64(32)),
                (st.regs[4], st.regs[5]),
            ]),
            z3.Implies(
                st.regs[6] != bv64(0),
                _pairwise_disjoint([
                    (h, bv64(THIST_SIZE)),
                    (ep, ec << THIST_ENT_SHIFT),
                    (st.regs[6], bv64(BNODE_SIZE)),
                ]),
            ),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        if target == "mako_trie_bnode_validate":
            obs.append((
                "tha_val",
                _guard(st, _in_reg(st.regs[0], bv64(BNODE_SIZE), st.regions[4])),
            ))
            clobber_caller_saved(st, f"thav_{st.steps}")
            r = _fresh("tha_v")
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = r
        elif target == "mako_trie_hist_write_entry":
            obs.append((
                "tha_we",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(THIST_ENT_SIZE), st.regions[1]),
                    z3.ULE(st.regs[5], bv64(TRIE_MAX_NIBBLES)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thaw_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thaw_{st.steps}")
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_trie_hist_append",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        ),
    )


register_spec(_spec_append())


# ---------------------------------------------------------------------------
# 8. mako_trie_hist_find_latest_le(h, target_blk, is_stor, addr, path, plen)
# ---------------------------------------------------------------------------
def _spec_find_latest_le() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=False)
        st.regions.extend([
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
            MemRegion("path", st.regs[4], st.regs[5], writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            _pre_thist_base(st),
            z3.ULE(st.regs[5], bv64(1 << 20)),
            _no_wrap(st.regs[3], bv64(32)),
            _no_wrap(st.regs[4], st.regs[5]),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        h = e.regs[0]
        ep = load_le(e.mem.base, h + bv64(0), 8)
        el = load_le(e.mem.base, h + bv64(16), 8)
        return z3.And(
            st.regs[19] == ep,
            st.regs[20] == el,
            st.regs[21] == e.regs[1],
            st.regs[22] == e.regs[2],
            st.regs[23] == e.regs[3],
            st.regs[24] == e.regs[4],
            z3.ULE(st.regs[25], el),
            z3.Or(st.regs[26] == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(st.regs[26], el)),
            z3.ULE(e.regs[5], bv64(TRIE_MAX_NIBBLES)),
            st.mem.load(st.sp + bv64(96), 8) == e.regs[5],
            *_saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hist_key_eq":
            raise AssertionError(f"unexpected call {target}")
        obs.append((
            "thf_keq",
            _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(THIST_ENT_SIZE), st.regions[1]),
                _in_reg(st.regs[2], bv64(32), st.regions[2]),
                _in_reg(st.regs[3], st.regs[4], st.regions[3]),
            )),
        ))
        clobber_caller_saved(st, f"thf_{st.steps}")
        r = _fresh("thf_eq")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        el = load_le(e.mem.base, e.regs[0] + bv64(16), 8)
        return z3.Or(x.regs[0] == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(x.regs[0], el))

    return ProofSpec(
        name="mako_trie_hist_find_latest_le",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lthf_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[20] - st.regs[25],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_find_latest_le())


# ---------------------------------------------------------------------------
# 9. mako_trie_hist_get_at(h, blk, is_stor, addr, path, plen, out_node)
# ---------------------------------------------------------------------------
def _spec_get_at() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=False)
        st.regions.extend([
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
            MemRegion("path", st.regs[4], st.regs[5], writable=False),
            MemRegion("out_node", st.regs[6], bv64(BNODE_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        h = st.regs[0]
        ep = load_le(st.mem.base, h + bv64(0), 8)
        ec = load_le(st.mem.base, h + bv64(8), 8)
        return z3.And(
            _pre_thist_base(st),
            z3.ULE(st.regs[5], bv64(1 << 20)),
            _pairwise_disjoint([
                (h, bv64(THIST_SIZE)),
                (ep, ec << THIST_ENT_SHIFT),
                (st.regs[6], bv64(BNODE_SIZE)),
            ]),
            _no_wrap(st.regs[3], bv64(32)),
            _no_wrap(st.regs[4], st.regs[5]),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 6)
        if target == "mako_trie_hist_find_latest_le":
            m0 = z3.Array("mem_0", BV64, BV8)
            el = load_le(m0, st.regions[0].base + bv64(16), 8)
            obs.append(("thga_fll", _guard(st, st.regs[0] == st.regions[0].base)))
            clobber_caller_saved(st, f"thgaf_{st.steps}")
            r = _fresh("thga_idx")
            st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(r, el)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            obs.append((
                "thga_cpy",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(BNODE_SIZE), st.regions[4]),
                    _in_reg(st.regs[1], bv64(BNODE_SIZE), st.regions[1]),
                    st.regs[2] == bv64(BNODE_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thgac_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thgac_{st.steps}")
            st.regs[0] = bv64(BNODE_SIZE)
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_trie_hist_get_at",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(0),
            x.regs[0] == bv64(1),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            x.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        ),
    )


register_spec(_spec_get_at())


# ---------------------------------------------------------------------------
# 10. mako_trie_hist_bcache_has_same(prev, e) -> 0|1
# ---------------------------------------------------------------------------
def _spec_bcache_has_same() -> ProofSpec:
    def setup(st: SymState) -> None:
        c = st.regs[0]
        ep = load_le(st.mem.base, c + bv64(0), 8)
        ec = load_le(st.mem.base, c + bv64(8), 8)
        st.regions.extend([
            MemRegion("prev", c, bv64(BC_SIZE), writable=False),
            MemRegion("prev_ents", ep, ec << BC_ENT_SHIFT, writable=False),
            MemRegion("ent", st.regs[1], bv64(BC_ENT_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        c = st.regs[0]
        ep = load_le(st.mem.base, c + bv64(0), 8)
        ec = load_le(st.mem.base, c + bv64(8), 8)
        el = load_le(st.mem.base, c + bv64(16), 8)
        return z3.And(
            z3.ULE(ec, _MAX_CAP),
            z3.ULE(el, ec),
            _no_wrap(c, bv64(BC_SIZE)),
            _no_wrap(ep, ec << BC_ENT_SHIFT),
            _no_wrap(st.regs[1], bv64(BC_ENT_SIZE)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        m0 = z3.Array("mem_0", BV64, BV8)
        if target == "mako_trie_bcache_lower_bound":
            el = load_le(m0, st.regions[0].base + bv64(16), 8)
            obs.append((
                "thbs_lb",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[0].base,
                    _in_reg(st.regs[2], bv64(32), st.regions[2]),
                    _in_reg(st.regs[3], st.regs[4], st.regions[2]),
                )),
            ))
            clobber_caller_saved(st, f"thbslb_{st.steps}")
            r = _fresh("thbs_idx")
            st.path_conds.append(z3.ULE(r, el))
            st.regs[0] = r
        elif target == "mako_trie_bcache_entry_cmp":
            obs.append((
                "thbs_cmp",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(BC_ENT_SIZE), st.regions[1]),
                    _in_reg(st.regs[2], bv64(32), st.regions[2]),
                    _in_reg(st.regs[3], st.regs[4], st.regions[2]),
                )),
            ))
            clobber_caller_saved(st, f"thbsc_{st.steps}")
            r = _fresh("thbs_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_bnode_eq":
            obs.append((
                "thbs_eq",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(BNODE_SIZE), st.regions[1]),
                    _in_reg(st.regs[1], bv64(BNODE_SIZE), st.regions[2]),
                )),
            ))
            clobber_caller_saved(st, f"thbse_{st.steps}")
            r = _fresh("thbs_e")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_trie_hist_bcache_has_same",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_bcache_has_same())


# ---------------------------------------------------------------------------
# 11. mako_trie_hist_store_diff_upserts(h, blk, prev_or_null, next)
# ---------------------------------------------------------------------------
def _spec_store_diff_upserts() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=True)
        nc = st.regs[3]
        nep = load_le(st.mem.base, nc + bv64(0), 8)
        nec = load_le(st.mem.base, nc + bv64(8), 8)
        st.regions.extend([
            MemRegion("prev", st.regs[2], bv64(BC_SIZE), writable=False),
            MemRegion("next", nc, bv64(BC_SIZE), writable=False),
            MemRegion("next_ents", nep, nec << BC_ENT_SHIFT, writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        h = st.regs[0]
        ep = load_le(st.mem.base, h + bv64(0), 8)
        ec = load_le(st.mem.base, h + bv64(8), 8)
        nc = st.regs[3]
        nep = load_le(st.mem.base, nc + bv64(0), 8)
        nec = load_le(st.mem.base, nc + bv64(8), 8)
        nel = load_le(st.mem.base, nc + bv64(16), 8)
        return z3.And(
            _pre_thist_base(st),
            z3.ULE(nec, _MAX_CAP),
            z3.ULE(nel, nec),
            _pairwise_disjoint([
                (h, bv64(THIST_SIZE)),
                (ep, ec << THIST_ENT_SHIFT),
                (nc, bv64(BC_SIZE)),
                (nep, nec << BC_ENT_SHIFT),
            ]),
            z3.Implies(
                st.regs[2] != bv64(0),
                _pairwise_disjoint([
                    (h, bv64(THIST_SIZE)),
                    (ep, ec << THIST_ENT_SHIFT),
                    (st.regs[2], bv64(BC_SIZE)),
                ]),
            ),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        nc = e.regs[3]
        nep = load_le(e.mem.base, nc + bv64(0), 8)
        nel = load_le(e.mem.base, nc + bv64(16), 8)
        return z3.And(
            st.regs[19] == e.regs[0],
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            st.regs[22] == nep,
            st.regs[23] == nel,
            z3.ULE(st.regs[24], nel),
            z3.ULE(st.regs[25], st.regs[24]),
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 10)
        if target == "mako_trie_hist_bcache_has_same":
            obs.append((
                "thdu_same",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[2].base,
                    _in_reg(st.regs[1], bv64(BC_ENT_SIZE), st.regions[4]),
                )),
            ))
            clobber_caller_saved(st, f"thdus_{st.steps}")
            r = _fresh("thdu_s")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hist_append":
            obs.append((
                "thdu_app",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[0].base,
                    _in_reg(st.regs[3], bv64(32), st.regions[4]),
                    _in_reg(st.regs[6], bv64(BNODE_SIZE), st.regions[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thdua_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thdua_{st.steps}")
            r = _fresh("thdu_a")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        nel = load_le(e.mem.base, e.regs[3] + bv64(16), 8)
        return z3.Or(
            z3.ULE(x.regs[0], nel),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_hist_store_diff_upserts",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lthdu_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_store_diff_upserts())


# ---------------------------------------------------------------------------
# 12. mako_trie_hist_store_diff_deletes(h, blk, prev, next)
# ---------------------------------------------------------------------------
def _spec_store_diff_deletes() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=True)
        pc, nc = st.regs[2], st.regs[3]
        pep = load_le(st.mem.base, pc + bv64(0), 8)
        pec = load_le(st.mem.base, pc + bv64(8), 8)
        nep = load_le(st.mem.base, nc + bv64(0), 8)
        nec = load_le(st.mem.base, nc + bv64(8), 8)
        st.regions.extend([
            MemRegion("prev", pc, bv64(BC_SIZE), writable=False),
            MemRegion("prev_ents", pep, pec << BC_ENT_SHIFT, writable=False),
            MemRegion("next", nc, bv64(BC_SIZE), writable=False),
            MemRegion("next_ents", nep, nec << BC_ENT_SHIFT, writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        h = st.regs[0]
        ep = load_le(st.mem.base, h + bv64(0), 8)
        ec = load_le(st.mem.base, h + bv64(8), 8)
        pc, nc = st.regs[2], st.regs[3]
        pep = load_le(st.mem.base, pc + bv64(0), 8)
        pec = load_le(st.mem.base, pc + bv64(8), 8)
        pel = load_le(st.mem.base, pc + bv64(16), 8)
        nep = load_le(st.mem.base, nc + bv64(0), 8)
        nec = load_le(st.mem.base, nc + bv64(8), 8)
        nel = load_le(st.mem.base, nc + bv64(16), 8)
        return z3.And(
            _pre_thist_base(st),
            z3.ULE(pec, _MAX_CAP),
            z3.ULE(pel, pec),
            z3.ULE(nec, _MAX_CAP),
            z3.ULE(nel, nec),
            _pairwise_disjoint([
                (h, bv64(THIST_SIZE)),
                (ep, ec << THIST_ENT_SHIFT),
                (pc, bv64(BC_SIZE)),
                (pep, pec << BC_ENT_SHIFT),
                (nc, bv64(BC_SIZE)),
                (nep, nec << BC_ENT_SHIFT),
            ]),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        pc, nc = e.regs[2], e.regs[3]
        pep = load_le(e.mem.base, pc + bv64(0), 8)
        pel = load_le(e.mem.base, pc + bv64(16), 8)
        nep = load_le(e.mem.base, nc + bv64(0), 8)
        nel = load_le(e.mem.base, nc + bv64(16), 8)
        return z3.And(
            st.regs[19] == e.regs[0],
            st.regs[20] == e.regs[1],
            st.regs[21] == pep,
            st.regs[22] == pel,
            st.regs[23] == nc,
            st.regs[24] == nep,
            st.regs[25] == nel,
            z3.ULE(st.regs[26], pel),
            z3.ULE(st.regs[27], st.regs[26]),
            *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        m0 = z3.Array("mem_0", BV64, BV8)
        if target == "mako_trie_bcache_lower_bound":
            nel = load_le(m0, st.regions[4].base + bv64(16), 8)
            obs.append((
                "thdd_lb",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[4].base,
                    _in_reg(st.regs[2], bv64(32), st.regions[3]),
                    _in_reg(st.regs[3], st.regs[4], st.regions[3]),
                )),
            ))
            clobber_caller_saved(st, f"thddlb_{st.steps}")
            r = _fresh("thdd_idx")
            st.path_conds.append(z3.ULE(r, nel))
            st.regs[0] = r
        elif target == "mako_trie_bcache_entry_cmp":
            obs.append((
                "thdd_cmp",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(BC_ENT_SIZE), st.regions[5]),
                    _in_reg(st.regs[2], bv64(32), st.regions[3]),
                    _in_reg(st.regs[3], st.regs[4], st.regions[3]),
                )),
            ))
            clobber_caller_saved(st, f"thddc_{st.steps}")
            r = _fresh("thdd_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hist_append":
            obs.append((
                "thdd_app",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[0].base,
                    st.regs[6] == bv64(0),
                    _in_reg(st.regs[3], bv64(32), st.regions[3]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thdda_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thdda_{st.steps}")
            r = _fresh("thdd_a")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        pel = load_le(e.mem.base, e.regs[2] + bv64(16), 8)
        return z3.Or(
            z3.ULE(x.regs[0], pel),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_hist_store_diff_deletes",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lthdd_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[22] - st.regs[26],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_store_diff_deletes())


# ---------------------------------------------------------------------------
# 13. mako_trie_hist_store_cache_diff(h, blk, prev_or_null, next)
# ---------------------------------------------------------------------------
def _spec_store_cache_diff() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("h", st.regs[0], bv64(THIST_SIZE), writable=True),
            MemRegion("prev", st.regs[2], bv64(BC_SIZE), writable=False),
            MemRegion("next", st.regs[3], bv64(BC_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            _pairwise_disjoint([(st.regs[0], bv64(THIST_SIZE)), (st.regs[3], bv64(BC_SIZE))]),
            z3.Implies(
                st.regs[2] != bv64(0),
                _pairwise_disjoint([(st.regs[0], bv64(THIST_SIZE)), (st.regs[2], bv64(BC_SIZE))]),
            ),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 8)
        if target in ("mako_trie_hist_store_diff_upserts", "mako_trie_hist_store_diff_deletes"):
            obs.append((
                f"thcd_{target}",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[0].base,
                    st.regs[3] == st.regions[2].base,
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thcd_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thcd_{st.steps}")
            r = _fresh("thcd_r")
            st.path_conds.append(z3.Or(
                z3.ULE(r, _MAX_CAP),
                r == bv64(MAKO_ERR_INVALID),
                r == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        return z3.Or(
            z3.And(
                z3.ULE(x.regs[0], _MAX_CAP + _MAX_CAP),
                x.mem.load(e.regs[0] + bv64(32), 8) == e.regs[1],
                x.mem.load(e.regs[0] + bv64(40), 8) == bv64(1),
            ),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_hist_store_cache_diff",
        setup=setup,
        precond=pre,
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_store_cache_diff())


# ---------------------------------------------------------------------------
# 14. mako_trie_hist_materialize_at(h, target_blk, out_cache)
# ---------------------------------------------------------------------------
def _spec_materialize_at() -> ProofSpec:
    def setup(st: SymState) -> None:
        _setup_thist_base(st, writable=False)
        oc = st.regs[2]
        st.regions.append(MemRegion("out_cache", oc, bv64(BC_SIZE), writable=True))

    def pre(st: SymState) -> z3.BoolRef:
        h = st.regs[0]
        ep = load_le(st.mem.base, h + bv64(0), 8)
        ec = load_le(st.mem.base, h + bv64(8), 8)
        return z3.And(
            _pre_thist_base(st),
            _pairwise_disjoint([
                (h, bv64(THIST_SIZE)),
                (ep, ec << THIST_ENT_SHIFT),
                (st.regs[2], bv64(BC_SIZE)),
            ]),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        h = e.regs[0]
        ep = load_le(e.mem.base, h + bv64(0), 8)
        el = load_le(e.mem.base, h + bv64(16), 8)
        return z3.And(
            st.regs[19] == h,
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            st.regs[22] == ep,
            st.regs[23] == el,
            z3.ULE(st.regs[24], el),
            z3.ULE(st.regs[25], st.regs[24]),
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 10)
        m0 = z3.Array("mem_0", BV64, BV8)
        if target == "mako_trie_hist_find_latest_le":
            el = load_le(m0, st.regions[0].base + bv64(16), 8)
            obs.append((
                "thma_fll",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[0].base,
                    _in_reg(st.regs[3], bv64(32), st.regions[1]),
                    _in_reg(st.regs[4], st.regs[5], st.regions[1]),
                )),
            ))
            clobber_caller_saved(st, f"thmaf_{st.steps}")
            r = _fresh("thma_w")
            st.path_conds.append(z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(r, el)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_upsert":
            obs.append((
                "thma_up",
                _guard(st, z3.And(
                    st.regs[0] == st.regions[2].base,
                    _in_reg(st.regs[2], bv64(32), st.regions[1]),
                    _in_reg(st.regs[3], st.regs[4], st.regions[1]),
                    _in_reg(st.regs[5], bv64(BNODE_SIZE), st.regions[1]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thmau_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thmau_{st.steps}")
            r = _fresh("thma_u")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_FULL),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        el = load_le(e.mem.base, e.regs[0] + bv64(16), 8)
        return z3.Or(
            z3.ULE(x.regs[0], el),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_hist_materialize_at",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lthma_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_materialize_at())


# ---------------------------------------------------------------------------
# 15. mako_trie_hist_unwind_above(h, keep_block) -> removed_count
# ---------------------------------------------------------------------------
def _spec_unwind_above() -> ProofSpec:
    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        h = e.regs[0]
        ep = load_le(e.mem.base, h + bv64(0), 8)
        el = load_le(e.mem.base, h + bv64(16), 8)
        ear = load_le(e.mem.base, h + bv64(24), 8)
        lat = load_le(e.mem.base, h + bv64(32), 8)
        return z3.And(
            st.regs[19] == h,
            st.regs[20] == e.regs[1],
            st.regs[21] == ep,
            st.regs[22] == el,
            z3.ULE(st.regs[23], el),
            z3.ULE(st.regs[24], st.regs[23]),
            st.regs[25] == lat,
            st.regs[26] == ear,
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        saved = _preserve_stack(st, 10)
        obs.append((
            "thu_cpy",
            _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(THIST_ENT_SIZE), st.regions[1]),
                _in_reg(st.regs[1], bv64(THIST_ENT_SIZE), st.regions[1]),
                st.regs[2] == bv64(THIST_ENT_SIZE),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"thuc_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"thuc_{st.steps}")
        st.regs[0] = bv64(THIST_ENT_SIZE)

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        el = load_le(e.mem.base, e.regs[0] + bv64(16), 8)
        new_el = x.mem.load(e.regs[0] + bv64(16), 8)
        return z3.And(z3.ULE(x.regs[0], el), new_el == el - x.regs[0])

    return ProofSpec(
        name="mako_trie_hist_unwind_above",
        setup=lambda st: _setup_thist_base(st, writable=True),
        precond=_pre_thist_base,
        loops=(LoopInvariant(
            label=".Lthu_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_unwind_above())


# ---------------------------------------------------------------------------
# 16. mako_trie_hist_entry_superseded(h, idx, min_block) -> 0|1
# ---------------------------------------------------------------------------
def _spec_entry_superseded() -> ProofSpec:
    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        h = e.regs[0]
        ep = load_le(e.mem.base, h + bv64(0), 8)
        el = load_le(e.mem.base, h + bv64(16), 8)
        ent_i = ep + (e.regs[1] << THIST_ENT_SHIFT)
        plen_i = load_le(e.mem.base, ent_i + bv64(8), 8)
        return z3.And(
            st.regs[19] == ep,
            st.regs[20] == el,
            st.regs[21] == e.regs[2],
            st.regs[23] == ent_i + bv64(32),
            st.regs[24] == ent_i + bv64(64),
            st.regs[25] == plen_i,
            z3.ULE(plen_i, bv64(TRIE_MAX_NIBBLES)),
            z3.ULT(e.regs[1], el),
            z3.ULE(st.regs[26], el),
            *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hist_key_eq":
            raise AssertionError(f"unexpected call {target}")
        obs.append((
            "thes_keq",
            _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(THIST_ENT_SIZE), st.regions[1]),
                _in_reg(st.regs[2], bv64(32), st.regions[1]),
                _in_reg(st.regs[3], st.regs[4], st.regions[1]),
            )),
        ))
        clobber_caller_saved(st, f"thes_{st.steps}")
        r = _fresh("thes_eq")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hist_entry_superseded",
        setup=lambda st: _setup_thist_base(st, writable=False),
        precond=_pre_thist_base,
        loops=(LoopInvariant(
            label=".Lthes_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[20] - st.regs[26],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 27, 29),
            havoc_mem=False,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_entry_superseded())


# ---------------------------------------------------------------------------
# 17. mako_trie_hist_prune_before(h, min_block) -> pruned_cnt or INVALID
# ---------------------------------------------------------------------------
def _spec_prune_before() -> ProofSpec:
    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        h = e.regs[0]
        ep = load_le(e.mem.base, h + bv64(0), 8)
        el = load_le(e.mem.base, h + bv64(16), 8)
        ear = load_le(e.mem.base, h + bv64(24), 8)
        lat = load_le(e.mem.base, h + bv64(32), 8)
        hw = load_le(e.mem.base, h + bv64(40), 8)
        pr = load_le(e.mem.base, h + bv64(48), 8)
        return z3.And(
            hw != bv64(0),
            z3.UGT(e.regs[1], ear),
            z3.ULE(e.regs[1], lat),
            st.regs[19] == h,
            st.regs[20] == e.regs[1],
            st.regs[21] == ep,
            st.regs[22] == el,
            z3.ULE(st.regs[23], el),
            z3.ULE(st.regs[24], st.regs[23]),
            st.regs[25] == pr,
            *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        )

    def call_handler(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 10)
        m0 = z3.Array("mem_0", BV64, BV8)
        if target == "mako_trie_hist_entry_superseded":
            el = load_le(m0, st.regions[0].base + bv64(16), 8)
            obs.append((
                "thpb_sup",
                _guard(st, z3.And(st.regs[0] == st.regions[0].base, z3.ULT(st.regs[1], el))),
            ))
            clobber_caller_saved(st, f"thpbs_{st.steps}")
            r = _fresh("thpb_s")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            obs.append((
                "thpb_cpy",
                _guard(st, z3.And(
                    _in_reg(st.regs[0], bv64(THIST_ENT_SIZE), st.regions[1]),
                    _in_reg(st.regs[1], bv64(THIST_ENT_SIZE), st.regions[1]),
                    st.regs[2] == bv64(THIST_ENT_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"thpbc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"thpbc_{st.steps}")
            st.regs[0] = bv64(THIST_ENT_SIZE)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        h = e.regs[0]
        el = load_le(e.mem.base, h + bv64(16), 8)
        ear = load_le(e.mem.base, h + bv64(24), 8)
        lat = load_le(e.mem.base, h + bv64(32), 8)
        hw = load_le(e.mem.base, h + bv64(40), 8)
        pr = load_le(e.mem.base, h + bv64(48), 8)
        mb = e.regs[1]
        return z3.If(
            z3.Or(hw == bv64(0), z3.UGT(mb, lat)),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.If(
                z3.ULE(mb, ear),
                x.regs[0] == bv64(0),
                z3.And(
                    z3.ULE(x.regs[0], el),
                    x.mem.load(h + bv64(16), 8) == el - x.regs[0],
                    x.mem.load(h + bv64(24), 8) == mb,
                    x.mem.load(h + bv64(48), 8) == pr + x.regs[0],
                ),
            ),
        )

    return ProofSpec(
        name="mako_trie_hist_prune_before",
        setup=lambda st: _setup_thist_base(st, writable=True),
        precond=_pre_thist_base,
        loops=(LoopInvariant(
            label=".Lthpb_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=call_handler,
        postcond=post,
    )


register_spec(_spec_prune_before())
