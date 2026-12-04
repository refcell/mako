"""Formal Z3 specifications for merged HashedPostState overlay, HashedAccount / HashedStorage
two-way cursors, and streaming cursor-driven Ethereum state_root computation
(src/execution/trie/hashed_cursor.S, 26 functions).
"""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_FULL = -14

HACC_ENT_SHIFT = 7
HACC_ENT_SIZE = 128
HSTOR_ENT_SHIFT = 7
HSTOR_ENT_SIZE = 128
HSTATE_SIZE = 64
HACUR_SIZE = 32
HSCUR_SIZE = 80
TRIE_BLD_SIZE = 55360
_MAX_CAP = bv64(1 << 20)

_ALL_CALLER = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
_FRESH_SEQ = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _FRESH_SEQ
    _FRESH_SEQ += 1
    return z3.BitVec(f"{prefix}_{_FRESH_SEQ}", 64)


def _guard(st: SymState, cond: z3.BoolRef) -> z3.BoolRef:
    return cond if not st.path_conds else z3.Implies(z3.And(*st.path_conds), cond)


def _no_wrap(base: z3.BitVecRef, length: z3.BitVecRef) -> z3.BoolRef:
    return z3.ULE(base, base + length)


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(al == bv64(0), bl == bv64(0), z3.ULE(a + al, b), z3.ULE(b + bl, a))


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


def _load_be256(mem: SymMem, base: z3.BitVecRef) -> z3.BitVecRef:
    w0 = _bswap64(mem.load(base + bv64(0), 8))
    w1 = _bswap64(mem.load(base + bv64(8), 8))
    w2 = _bswap64(mem.load(base + bv64(16), 8))
    w3 = _bswap64(mem.load(base + bv64(24), 8))
    return z3.Concat(w0, w1, w2, w3)


def _hstate_acc_regions(st: SymState, hs: z3.BitVecRef, name: str, writable: bool) -> None:
    ap = load_le(st.mem.base, hs + bv64(0), 8)
    ac = load_le(st.mem.base, hs + bv64(8), 8)
    st.regions.extend([
        MemRegion(name, hs, bv64(HSTATE_SIZE), writable=writable),
        MemRegion(f"{name}_accs", ap, ac << HACC_ENT_SHIFT, writable=writable),
    ])


def _hstate_slot_regions(st: SymState, hs: z3.BitVecRef, name: str, writable: bool) -> None:
    sp_arr = load_le(st.mem.base, hs + bv64(24), 8)
    sc = load_le(st.mem.base, hs + bv64(32), 8)
    st.regions.extend([
        MemRegion(name, hs, bv64(HSTATE_SIZE), writable=writable),
        MemRegion(f"{name}_slots", sp_arr, sc << HSTOR_ENT_SHIFT, writable=writable),
    ])


def _pre_hs_acc(st: SymState, hs: z3.BitVecRef) -> z3.BoolRef:
    ap = load_le(st.mem.base, hs + bv64(0), 8)
    ac = load_le(st.mem.base, hs + bv64(8), 8)
    al = load_le(st.mem.base, hs + bv64(16), 8)
    return z3.And(
        z3.ULE(ac, _MAX_CAP), z3.ULE(al, ac),
        _pairwise_disjoint([(hs, bv64(HSTATE_SIZE)), (ap, ac << HACC_ENT_SHIFT)]),
    )


def _pre_hs_slot(st: SymState, hs: z3.BitVecRef) -> z3.BoolRef:
    sp_arr = load_le(st.mem.base, hs + bv64(24), 8)
    sc = load_le(st.mem.base, hs + bv64(32), 8)
    sl = load_le(st.mem.base, hs + bv64(40), 8)
    return z3.And(
        z3.ULE(sc, _MAX_CAP), z3.ULE(sl, sc),
        _pairwise_disjoint([(hs, bv64(HSTATE_SIZE)), (sp_arr, sc << HSTOR_ENT_SHIFT)]),
    )


# ---------------------------------------------------------------------------
# 1. mako_trie_hstate_init(hs, accs, acc_cap, slots, slot_cap)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_trie_hstate_init",
    setup=lambda st: st.regions.append(
        MemRegion("hs", st.regs[0], bv64(HSTATE_SIZE), writable=True),
    ),
    postcond=lambda e, x: z3.And(
        x.mem.load(e.regs[0] + bv64(0), 8) == e.regs[1],
        x.mem.load(e.regs[0] + bv64(8), 8) == e.regs[2],
        x.mem.load(e.regs[0] + bv64(16), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(24), 8) == e.regs[3],
        x.mem.load(e.regs[0] + bv64(32), 8) == e.regs[4],
        x.mem.load(e.regs[0] + bv64(40), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(48), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(56), 8) == bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 2. mako_trie_hstate_cmp32(a, b) -> exact 256-bit unsigned BE lexicographical order
# ---------------------------------------------------------------------------
def _post_cmp32(e: SymState, x: SymState) -> z3.BoolRef:
    av = _load_be256(e.mem, e.regs[0])
    bv = _load_be256(e.mem, e.regs[1])
    return x.regs[0] == z3.If(z3.ULT(av, bv), bv64(-1), z3.If(av == bv, bv64(0), bv64(1)))


register_spec(ProofSpec(
    name="mako_trie_hstate_cmp32",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ]),
    postcond=_post_cmp32,
))


# ---------------------------------------------------------------------------
# 3. mako_trie_hstate_cmp64(a_addr, a_slot, b_addr, b_slot) -> -1 | 0 | 1
# ---------------------------------------------------------------------------
def _spec_cmp64() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("aa", st.regs[0], bv64(32), writable=False),
            MemRegion("as", st.regs[1], bv64(32), writable=False),
            MemRegion("ba", st.regs[2], bv64(32), writable=False),
            MemRegion("bs", st.regs[3], bv64(32), writable=False),
        ])

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hstate_cmp32":
            raise AssertionError(target)
        obs.append((f"c64_{st.steps}", _guard(st, z3.And(
            _any_r(st, st.regs[0], bv64(32)), _any_r(st, st.regs[1], bv64(32)),
        ))))
        clobber_caller_saved(st, f"c64_{st.steps}")
        r = _fresh("c64")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hstate_cmp64",
        setup=setup,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(-1), x.regs[0] == bv64(0), x.regs[0] == bv64(1),
        ),
    )


register_spec(_spec_cmp64())


# ---------------------------------------------------------------------------
# 4. mako_trie_hstate_acc_lb(hs, addr) -> 0..hs->acc_len
# ---------------------------------------------------------------------------
def _spec_acc_lb() -> ProofSpec:
    def setup(st: SymState) -> None:
        _hstate_acc_regions(st, st.regs[0], "hs", writable=False)
        st.regions.append(MemRegion("addr", st.regs[1], bv64(32), writable=False))

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        ap = load_le(e.mem.base, e.regs[0] + bv64(0), 8)
        al = load_le(e.mem.base, e.regs[0] + bv64(16), 8)
        return z3.And(
            st.regs[19] == ap,
            st.regs[20] == e.regs[1],
            z3.ULE(st.regs[21], st.regs[22]),
            z3.ULE(st.regs[22], al),
            *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hstate_cmp32":
            raise AssertionError(target)
        obs.append(("alb_cmp", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[1]),
            _in_reg(st.regs[1], bv64(32), st.regions[2]),
        ))))
        clobber_caller_saved(st, f"alb_{st.steps}")
        r = _fresh("alb")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hstate_acc_lb",
        setup=setup,
        precond=lambda st: z3.And(_pre_hs_acc(st, st.regs[0]), _no_wrap(st.regs[1], bv64(32))),
        loops=(LoopInvariant(
            label=".Lhalb_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[22] - st.regs[21],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 29),
            havoc_mem=False,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=lambda e, x: z3.ULE(x.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
    )


register_spec(_spec_acc_lb())


# ---------------------------------------------------------------------------
# 5. mako_trie_hstate_slot_lb(hs, addr, slot) -> 0..hs->slot_len
# ---------------------------------------------------------------------------
def _spec_slot_lb() -> ProofSpec:
    def setup(st: SymState) -> None:
        _hstate_slot_regions(st, st.regs[0], "hs", writable=False)
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("slot", st.regs[2], bv64(32), writable=False),
        ])

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        sp_arr = load_le(e.mem.base, e.regs[0] + bv64(24), 8)
        sl = load_le(e.mem.base, e.regs[0] + bv64(40), 8)
        return z3.And(
            st.regs[19] == sp_arr,
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            z3.ULE(st.regs[22], st.regs[23]),
            z3.ULE(st.regs[23], sl),
            *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hstate_cmp64":
            raise AssertionError(target)
        obs.append(("slb_cmp", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[1]),
            _in_reg(st.regs[1], bv64(32), st.regions[1]),
            _in_reg(st.regs[2], bv64(32), st.regions[2]),
            _in_reg(st.regs[3], bv64(32), st.regions[3]),
        ))))
        clobber_caller_saved(st, f"slb_{st.steps}")
        r = _fresh("slb")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hstate_slot_lb",
        setup=setup,
        precond=lambda st: z3.And(
            _pre_hs_slot(st, st.regs[0]),
            _no_wrap(st.regs[1], bv64(32)),
            _no_wrap(st.regs[2], bv64(32)),
        ),
        loops=(LoopInvariant(
            label=".Lhslb_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[23] - st.regs[22],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 29),
            havoc_mem=False,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=lambda e, x: z3.ULE(x.regs[0], load_le(e.mem.base, e.regs[0] + bv64(40), 8)),
    )


register_spec(_spec_slot_lb())


# ---------------------------------------------------------------------------
# 6. mako_trie_hstate_shift128(entries, len, idx)
# ---------------------------------------------------------------------------
def _spec_shift128() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.append(MemRegion("ents", st.regs[0], (st.regs[1] + bv64(1)) << 7, writable=True))

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[19] == e.regs[0],
            st.regs[21] == e.regs[2],
            z3.ULE(st.regs[21], st.regs[20]),
            z3.ULE(st.regs[20], e.regs[1]),
            *_saved_frame(e, st, 48, (19, 20, 21)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(target)
        saved = _preserve_stack(st, 6)
        obs.append(("sh128_cpy", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(128), st.regions[0]),
            _in_reg(st.regs[1], bv64(128), st.regions[0]),
            st.regs[2] == bv64(128),
        ))))
        st.mem = _restore_stack(z3.Array(f"sh128_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"sh128_{st.steps}")
        st.regs[0] = bv64(128)

    return ProofSpec(
        name="mako_trie_hstate_shift128",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[1], _MAX_CAP),
            z3.ULE(st.regs[2], st.regs[1]),
            _no_wrap(st.regs[0], (st.regs[1] + bv64(1)) << 7),
        ),
        loops=(LoopInvariant(
            label=".Lhsh_loop",
            invariant=inv,
            variant=lambda e, st: st.regs[20] - st.regs[21],
            havoc_regs=_ALL_CALLER + (19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=lambda e, x: z3.BoolVal(True),
    )


register_spec(_spec_shift128())


# ---------------------------------------------------------------------------
# 7a. mako_trie_hstate_write_acc(dst, addr_hash, nonce, balance, code_hash, flags)
# ---------------------------------------------------------------------------
def _spec_write_acc() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(HACC_ENT_SIZE), writable=True),
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("bal", st.regs[3], bv64(32), writable=False),
            MemRegion("chash", st.regs[4], bv64(32), writable=False),
        ])

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(target)
        saved = _preserve_stack(st, 8)
        obs.append((f"wa_cpy_{st.steps}", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[0]),
            _any_r(st, st.regs[1], bv64(32)),
            st.regs[2] == bv64(32),
        ))))
        st.mem = _restore_stack(z3.Array(f"wacp_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"wacp_{st.steps}")
        st.regs[0] = bv64(32)

    return ProofSpec(
        name="mako_trie_hstate_write_acc",
        setup=setup,
        precond=lambda st: _pairwise_disjoint([
            (st.regs[0], bv64(HACC_ENT_SIZE)),
            (st.regs[1], bv64(32)),
            (st.regs[3], bv64(32)),
            (st.regs[4], bv64(32)),
        ]),
        call_handler=ch,
        postcond=lambda e, x: z3.BoolVal(True),
    )


register_spec(_spec_write_acc())


# ---------------------------------------------------------------------------
# 7b. mako_trie_hstate_put_account(hs, addr_hash, nonce, balance, code_hash, flags)
# ---------------------------------------------------------------------------
def _spec_put_account() -> ProofSpec:
    def setup(st: SymState) -> None:
        _hstate_acc_regions(st, st.regs[0], "hs", writable=True)
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("bal", st.regs[3], bv64(32), writable=False),
            MemRegion("chash", st.regs[4], bv64(32), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        hs = st.regs[0]
        ap = load_le(st.mem.base, hs + bv64(0), 8)
        ac = load_le(st.mem.base, hs + bv64(8), 8)
        return z3.And(
            _pre_hs_acc(st, hs),
            _pairwise_disjoint([
                (hs, bv64(HSTATE_SIZE)),
                (ap, ac << HACC_ENT_SHIFT),
                (st.regs[1], bv64(32)),
                (st.regs[3], bv64(32)),
                (st.regs[4], bv64(32)),
            ]),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        m0 = z3.Array("mem_0", BV64, BV8)
        al = load_le(m0, st.regions[0].base + bv64(16), 8)
        if target == "mako_trie_hstate_acc_lb":
            obs.append(("pa_lb", _guard(st, st.regs[0] == st.regions[0].base)))
            clobber_caller_saved(st, f"palb_{st.steps}")
            r = _fresh("pa_idx")
            st.path_conds.append(z3.ULE(r, al))
            st.regs[0] = r
        elif target == "mako_trie_hstate_cmp32":
            obs.append(("pa_cmp", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[1]),
                _in_reg(st.regs[1], bv64(32), st.regions[2]),
            ))))
            clobber_caller_saved(st, f"pac_{st.steps}")
            r = _fresh("pa_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hstate_shift128":
            obs.append(("pa_sh", _guard(st, z3.And(
                st.regs[0] == st.regions[1].base,
                st.regs[1] == al,
                z3.ULE(st.regs[2], al),
            ))))
            st.mem = _restore_stack(z3.Array(f"pash_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pash_{st.steps}")
        elif target == "mako_trie_hstate_write_acc":
            obs.append(("pa_wa", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(HACC_ENT_SIZE), st.regions[1]),
                st.regs[1] == st.regions[2].base,
                st.regs[3] == st.regions[3].base,
                st.regs[4] == st.regions[4].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"pawa_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pawa_{st.steps}")
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hstate_put_account",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_FULL)),
    )


register_spec(_spec_put_account())


# ---------------------------------------------------------------------------
# 8a. mako_trie_hstate_write_slot(dst, addr_hash, slot_hash, val, deleted)
# ---------------------------------------------------------------------------
def _spec_write_slot() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(HSTOR_ENT_SIZE), writable=True),
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("slot", st.regs[2], bv64(32), writable=False),
            MemRegion("val", st.regs[3], bv64(32), writable=False),
        ])

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(target)
        saved = _preserve_stack(st, 8)
        obs.append((f"ws_cpy_{st.steps}", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[0]),
            _any_r(st, st.regs[1], bv64(32)),
            st.regs[2] == bv64(32),
        ))))
        st.mem = _restore_stack(z3.Array(f"wscp_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"wscp_{st.steps}")
        st.regs[0] = bv64(32)

    return ProofSpec(
        name="mako_trie_hstate_write_slot",
        setup=setup,
        precond=lambda st: _pairwise_disjoint([
            (st.regs[0], bv64(HSTOR_ENT_SIZE)),
            (st.regs[1], bv64(32)),
            (st.regs[2], bv64(32)),
            (st.regs[3], bv64(32)),
        ]),
        call_handler=ch,
        postcond=lambda e, x: z3.BoolVal(True),
    )


register_spec(_spec_write_slot())


# ---------------------------------------------------------------------------
# 8b. mako_trie_hstate_put_slot(hs, addr_hash, slot_hash, val, deleted)
# ---------------------------------------------------------------------------
def _spec_put_slot() -> ProofSpec:
    def setup(st: SymState) -> None:
        _hstate_slot_regions(st, st.regs[0], "hs", writable=True)
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("slot", st.regs[2], bv64(32), writable=False),
            MemRegion("val", st.regs[3], bv64(32), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        hs = st.regs[0]
        sp_arr = load_le(st.mem.base, hs + bv64(24), 8)
        sc = load_le(st.mem.base, hs + bv64(32), 8)
        return z3.And(
            _pre_hs_slot(st, hs),
            _pairwise_disjoint([
                (hs, bv64(HSTATE_SIZE)),
                (sp_arr, sc << HSTOR_ENT_SHIFT),
                (st.regs[1], bv64(32)),
                (st.regs[2], bv64(32)),
                (st.regs[3], bv64(32)),
            ]),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        m0 = z3.Array("mem_0", BV64, BV8)
        sl = load_le(m0, st.regions[0].base + bv64(40), 8)
        if target == "mako_u256_is_zero":
            obs.append(("ps_iz", _guard(st, _in_reg(st.regs[0], bv64(32), st.regions[4]))))
            clobber_caller_saved(st, f"psiz_{st.steps}")
            r = _fresh("ps_z")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hstate_slot_lb":
            obs.append(("ps_lb", _guard(st, st.regs[0] == st.regions[0].base)))
            clobber_caller_saved(st, f"pslb_{st.steps}")
            r = _fresh("ps_idx")
            st.path_conds.append(z3.ULE(r, sl))
            st.regs[0] = r
        elif target == "mako_trie_hstate_cmp64":
            obs.append(("ps_cmp", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[1]),
                _in_reg(st.regs[1], bv64(32), st.regions[1]),
            ))))
            clobber_caller_saved(st, f"psc_{st.steps}")
            r = _fresh("ps_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hstate_shift128":
            obs.append(("ps_sh", _guard(st, z3.And(
                st.regs[0] == st.regions[1].base,
                st.regs[1] == sl,
                z3.ULE(st.regs[2], sl),
            ))))
            st.mem = _restore_stack(z3.Array(f"pssh_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pssh_{st.steps}")
        elif target == "mako_trie_hstate_write_slot":
            obs.append(("ps_ws", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(HSTOR_ENT_SIZE), st.regions[1]),
                st.regs[1] == st.regions[2].base,
                st.regs[2] == st.regions[3].base,
                st.regs[3] == st.regions[4].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"psws_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"psws_{st.steps}")
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hstate_put_slot",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(MAKO_OK), x.regs[0] == bv64(MAKO_ERR_FULL)),
    )


register_spec(_spec_put_slot())


# ---------------------------------------------------------------------------
# 9. mako_trie_hstate_acc_is_wiped(hs_or_null, addr_hash) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_acc_is_wiped() -> ProofSpec:
    def setup(st: SymState) -> None:
        _hstate_acc_regions(st, st.regs[0], "hs", writable=False)
        st.regions.append(MemRegion("addr", st.regs[1], bv64(32), writable=False))

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            _no_wrap(st.regs[1], bv64(32)),
            z3.Implies(st.regs[0] != bv64(0), _pre_hs_acc(st, st.regs[0])),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        m0 = z3.Array("mem_0", BV64, BV8)
        al = load_le(m0, st.regions[0].base + bv64(16), 8)
        if target == "mako_trie_hstate_acc_lb":
            obs.append(("aw_lb", _guard(st, st.regs[0] == st.regions[0].base)))
            clobber_caller_saved(st, f"awlb_{st.steps}")
            r = _fresh("aw_idx")
            st.path_conds.append(z3.ULE(r, al))
            st.regs[0] = r
        elif target == "mako_trie_hstate_cmp32":
            obs.append(("aw_cmp", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[1]),
                _in_reg(st.regs[1], bv64(32), st.regions[2]),
            ))))
            clobber_caller_saved(st, f"awc_{st.steps}")
            r = _fresh("aw_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hstate_acc_is_wiped",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.If(
            e.regs[0] == bv64(0),
            x.regs[0] == bv64(0),
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
        ),
    )


register_spec(_spec_acc_is_wiped())


# ---------------------------------------------------------------------------
# 10. mako_trie_hcur_acc_init(cur, base, overlay)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_trie_hcur_acc_init",
    setup=lambda st: st.regions.append(
        MemRegion("cur", st.regs[0], bv64(HACUR_SIZE), writable=True),
    ),
    postcond=lambda e, x: z3.And(
        x.mem.load(e.regs[0] + bv64(0), 8) == e.regs[1],
        x.mem.load(e.regs[0] + bv64(8), 8) == e.regs[2],
        x.mem.load(e.regs[0] + bv64(16), 8) == bv64(0),
        x.mem.load(e.regs[0] + bv64(24), 8) == bv64(0),
    ),
))


# ---------------------------------------------------------------------------
# 11a. mako_trie_hcur_acc_next_inner(base_accs, base_len, ov_accs, ov_len, cur, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hcur_acc_next_inner() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("base_accs", st.regs[0], st.regs[1] << HACC_ENT_SHIFT, writable=False),
            MemRegion("ov_accs", st.regs[2], st.regs[3] << HACC_ENT_SHIFT, writable=False),
            MemRegion("cur", st.regs[4], bv64(HACUR_SIZE), writable=True),
            MemRegion("out", st.regs[5], bv64(HACC_ENT_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[1], _MAX_CAP),
            z3.ULE(st.regs[3], _MAX_CAP),
            _pairwise_disjoint([
                (st.regs[0], st.regs[1] << HACC_ENT_SHIFT),
                (st.regs[2], st.regs[3] << HACC_ENT_SHIFT),
                (st.regs[4], bv64(HACUR_SIZE)),
                (st.regs[5], bv64(HACC_ENT_SIZE)),
            ]),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[19] == e.regs[4],
            st.regs[20] == e.regs[5],
            st.regs[21] == e.regs[0],
            st.regs[22] == e.regs[1],
            st.regs[23] == e.regs[2],
            st.regs[24] == e.regs[3],
            z3.ULE(st.regs[25], e.regs[1]),
            z3.ULE(st.regs[26], e.regs[3]),
            *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        if target == "mako_trie_hstate_cmp32":
            obs.append(("han_cmp", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[0]),
                _in_reg(st.regs[1], bv64(32), st.regions[1]),
            ))))
            clobber_caller_saved(st, f"hanc_{st.steps}")
            r = _fresh("han_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            obs.append(("han_cpy", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(HACC_ENT_SIZE), st.regions[3]),
                z3.Or(
                    _in_reg(st.regs[1], bv64(HACC_ENT_SIZE), st.regions[0]),
                    _in_reg(st.regs[1], bv64(HACC_ENT_SIZE), st.regions[1]),
                ),
                st.regs[2] == bv64(HACC_ENT_SIZE),
            ))))
            st.mem = _restore_stack(z3.Array(f"hancp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hancp_{st.steps}")
            st.regs[0] = bv64(HACC_ENT_SIZE)
        else:
            raise AssertionError(target)

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        cur = e.regs[4]
        return z3.And(
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
            z3.ULE(x.mem.load(cur + bv64(16), 8), e.regs[1]),
            z3.ULE(x.mem.load(cur + bv64(24), 8), e.regs[3]),
        )

    return ProofSpec(
        name="mako_trie_hcur_acc_next_inner",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lhan_loop",
            invariant=inv,
            variant=lambda e, st: (st.regs[22] - st.regs[25]) + (st.regs[24] - st.regs[26]),
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=post,
    )


register_spec(_spec_hcur_acc_next_inner())


# ---------------------------------------------------------------------------
# 11b. mako_trie_hcur_acc_next(cur, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hcur_acc_next() -> ProofSpec:
    def setup(st: SymState) -> None:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        st.regions.extend([
            MemRegion("cur", cur, bv64(HACUR_SIZE), writable=True),
            MemRegion("out", st.regs[1], bv64(HACC_ENT_SIZE), writable=True),
            MemRegion("base", bp, z3.If(bp == bv64(0), bv64(0), bv64(HSTATE_SIZE)), writable=False),
            MemRegion("ov", op, z3.If(op == bv64(0), bv64(0), bv64(HSTATE_SIZE)), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        return z3.And(
            z3.Implies(bp != bv64(0), _pre_hs_acc(st, bp)),
            z3.Implies(op != bv64(0), _pre_hs_acc(st, op)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hcur_acc_next_inner":
            raise AssertionError(target)
        saved = _preserve_stack(st, 2)
        obs.append(("han_in", _guard(st, z3.And(
            z3.ULE(st.regs[1], _MAX_CAP),
            z3.ULE(st.regs[3], _MAX_CAP),
            st.regs[4] == st.regions[0].base,
            st.regs[5] == st.regions[1].base,
        ))))
        st.mem = _restore_stack(z3.Array(f"hani_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hani_{st.steps}")
        r = _fresh("han_r")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hcur_acc_next",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_hcur_acc_next())


# ---------------------------------------------------------------------------
# 12. mako_trie_hcur_acc_seek(cur, key32, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hcur_acc_seek() -> ProofSpec:
    def setup(st: SymState) -> None:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        st.regions.extend([
            MemRegion("cur", cur, bv64(HACUR_SIZE), writable=True),
            MemRegion("key", st.regs[1], bv64(32), writable=False),
            MemRegion("out", st.regs[2], bv64(HACC_ENT_SIZE), writable=True),
            MemRegion("base", bp, bv64(HSTATE_SIZE), writable=False),
            MemRegion("ov", op, bv64(HSTATE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        return z3.And(
            _pairwise_disjoint([
                (cur, bv64(HACUR_SIZE)),
                (st.regs[1], bv64(32)),
                (st.regs[2], bv64(HACC_ENT_SIZE)),
            ]),
            z3.Implies(bp != bv64(0), _disjoint(cur, bv64(HACUR_SIZE), bp, bv64(HSTATE_SIZE))),
            z3.Implies(op != bv64(0), _disjoint(cur, bv64(HACUR_SIZE), op, bv64(HSTATE_SIZE))),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 8)
        if target == "mako_trie_hstate_acc_lb":
            obs.append((f"has_lb_{st.steps}", _guard(st, z3.And(
                z3.Or(st.regs[0] == st.regions[3].base, st.regs[0] == st.regions[4].base),
                st.regs[1] == st.regions[1].base,
            ))))
            clobber_caller_saved(st, f"haslb_{st.steps}")
            st.regs[0] = _fresh("has_idx")
        elif target == "mako_trie_hcur_acc_next":
            obs.append(("has_next", _guard(st, z3.And(
                st.regs[0] == st.regions[0].base, st.regs[1] == st.regions[2].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"hasn_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hasn_{st.steps}")
            r = _fresh("has_r")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hcur_acc_seek",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_hcur_acc_seek())


# ---------------------------------------------------------------------------
# 13. mako_trie_hcur_stor_set_addr(cur, addr_hash)
# ---------------------------------------------------------------------------
def _spec_stor_set_addr() -> ProofSpec:
    def setup(st: SymState) -> None:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        st.regions.extend([
            MemRegion("cur", cur, bv64(HSCUR_SIZE), writable=True),
            MemRegion("addr", st.regs[1], bv64(32), writable=False),
            MemRegion("base", bp, bv64(HSTATE_SIZE), writable=False),
            MemRegion("ov", op, bv64(HSTATE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        return z3.And(
            _pairwise_disjoint([(cur, bv64(HSCUR_SIZE)), (st.regs[1], bv64(32))]),
            z3.Implies(bp != bv64(0), _disjoint(cur, bv64(HSCUR_SIZE), bp, bv64(HSTATE_SIZE))),
            z3.Implies(op != bv64(0), _disjoint(cur, bv64(HSCUR_SIZE), op, bv64(HSTATE_SIZE))),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 8)
        if target == "mako_trie_memcpy":
            obs.append(("hssa_cpy", _guard(st, z3.And(
                st.regs[0] == st.regions[0].base + bv64(48),
                st.regs[1] == st.regions[1].base,
                st.regs[2] == bv64(32),
            ))))
            st.mem = _restore_stack(z3.Array(f"hssac_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hssac_{st.steps}")
            st.regs[0] = bv64(32)
        elif target == "mako_trie_hstate_acc_is_wiped":
            obs.append(("hssa_w", _guard(st, z3.And(
                st.regs[0] == st.regions[3].base,
                st.regs[1] == st.regions[0].base + bv64(48),
            ))))
            clobber_caller_saved(st, f"hssaw_{st.steps}")
            r = _fresh("hssa_w")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hstate_slot_lb":
            obs.append((f"hssa_lb_{st.steps}", _guard(st, z3.And(
                z3.Or(st.regs[0] == st.regions[2].base, st.regs[0] == st.regions[3].base),
                st.regs[1] == st.regions[0].base + bv64(48),
                st.regs[2] == st.sp + bv64(64),
            ))))
            clobber_caller_saved(st, f"hssal_{st.steps}")
            st.regs[0] = _fresh("hssa_idx")
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hcur_stor_set_addr",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(
            x.mem.load(e.regs[0] + bv64(32), 8) == bv64(0),
            x.mem.load(e.regs[0] + bv64(32), 8) == bv64(1),
        ),
    )


register_spec(_spec_stor_set_addr())


# ---------------------------------------------------------------------------
# 14. mako_trie_hcur_stor_init(cur, base, overlay, addr_hash)
# ---------------------------------------------------------------------------
def _spec_stor_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("cur", st.regs[0], bv64(HSCUR_SIZE), writable=True),
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
        ])

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hcur_stor_set_addr":
            raise AssertionError(target)
        saved = _preserve_stack(st, 2)
        obs.append(("hsi_sa", _guard(st, z3.And(
            st.regs[0] == st.regions[0].base, st.regs[1] == st.regions[1].base,
        ))))
        st.mem = _restore_stack(z3.Array(f"hsi_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hsi_{st.steps}")

    return ProofSpec(
        name="mako_trie_hcur_stor_init",
        setup=setup,
        precond=lambda st: _pairwise_disjoint([
            (st.regs[0], bv64(HSCUR_SIZE)), (st.regs[3], bv64(32)),
        ]),
        call_handler=ch,
        postcond=lambda e, x: z3.BoolVal(True),
    )


register_spec(_spec_stor_init())


# ---------------------------------------------------------------------------
# 15. mako_trie_hcur_stor_peek(slots, pos, len, addr_hash) -> &slots[pos] | 0
# ---------------------------------------------------------------------------
def _spec_stor_peek() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("slots", st.regs[0], st.regs[2] << HSTOR_ENT_SHIFT, writable=False),
            MemRegion("addr", st.regs[3], bv64(32), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[2], _MAX_CAP),
            _no_wrap(st.regs[0], st.regs[2] << HSTOR_ENT_SHIFT),
            _no_wrap(st.regs[3], bv64(32)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hstate_cmp32":
            raise AssertionError(target)
        obs.append(("hsp_cmp", _guard(st, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[0]),
            st.regs[1] == st.regions[1].base,
        ))))
        clobber_caller_saved(st, f"hsp_{st.steps}")
        r = _fresh("hsp_c")
        st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        ent = e.regs[0] + (e.regs[1] << HSTOR_ENT_SHIFT)
        return z3.If(
            z3.UGE(e.regs[1], e.regs[2]),
            x.regs[0] == bv64(0),
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == ent),
        )

    return ProofSpec(
        name="mako_trie_hcur_stor_peek",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=post,
    )


register_spec(_spec_stor_peek())


# ---------------------------------------------------------------------------
# 16. mako_trie_hcur_stor_next(cur, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
# 16a. mako_trie_hcur_stor_next_inner(base_slots, base_len, ov_slots, ov_len, cur, out_ent)
# ---------------------------------------------------------------------------
def _spec_hcur_stor_next_inner() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("base_slots", st.regs[0], st.regs[1] << HSTOR_ENT_SHIFT, writable=False),
            MemRegion("ov_slots", st.regs[2], st.regs[3] << HSTOR_ENT_SHIFT, writable=False),
            MemRegion("cur", st.regs[4], bv64(HSCUR_SIZE), writable=True),
            MemRegion("out", st.regs[5], bv64(HSTOR_ENT_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[1], _MAX_CAP),
            z3.ULE(st.regs[3], _MAX_CAP),
            _pairwise_disjoint([
                (st.regs[0], st.regs[1] << HSTOR_ENT_SHIFT),
                (st.regs[2], st.regs[3] << HSTOR_ENT_SHIFT),
                (st.regs[4], bv64(HSCUR_SIZE)),
                (st.regs[5], bv64(HSTOR_ENT_SIZE)),
            ]),
        )

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            st.regs[19] == e.regs[4],
            st.regs[20] == e.regs[5],
            st.regs[21] == e.regs[0],
            st.regs[22] == e.regs[1],
            st.regs[23] == e.regs[2],
            st.regs[24] == e.regs[3],
            z3.ULE(st.regs[25], e.regs[1]),
            z3.ULE(st.regs[26], e.regs[3]),
            *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 12)
        if target == "mako_trie_hcur_stor_peek":
            sbase, pos, slen = st.regs[0], st.regs[1], st.regs[2]
            obs.append((
                f"hsn_pk_{st.steps}", _guard(st, st.regs[3] == st.regions[2].base + bv64(48)),
            ))
            clobber_caller_saved(st, f"hsnp_{st.steps}")
            r = _fresh("hsn_p")
            ent = sbase + (pos << HSTOR_ENT_SHIFT)
            st.path_conds.append(z3.If(
                z3.UGE(pos, slen), r == bv64(0), z3.Or(r == bv64(0), r == ent),
            ))
            st.regs[0] = r
        elif target == "mako_trie_hstate_cmp32":
            obs.append(("hsn_cmp", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[0]),
                _in_reg(st.regs[1], bv64(32), st.regions[1]),
            ))))
            clobber_caller_saved(st, f"hsnc_{st.steps}")
            r = _fresh("hsn_c")
            st.path_conds.append(z3.Or(r == bv64(-1), r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_u256_is_zero":
            obs.append(("hsn_iz", _guard(st, z3.Or(
                _in_reg(st.regs[0], bv64(32), st.regions[0]),
                _in_reg(st.regs[0], bv64(32), st.regions[1]),
            ))))
            clobber_caller_saved(st, f"hsnz_{st.steps}")
            r = _fresh("hsn_z")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            obs.append(("hsn_cpy", _guard(st, z3.And(
                _in_reg(st.regs[0], bv64(HSTOR_ENT_SIZE), st.regions[3]),
                z3.Or(
                    _in_reg(st.regs[1], bv64(HSTOR_ENT_SIZE), st.regions[0]),
                    _in_reg(st.regs[1], bv64(HSTOR_ENT_SIZE), st.regions[1]),
                ),
                st.regs[2] == bv64(HSTOR_ENT_SIZE),
            ))))
            st.mem = _restore_stack(z3.Array(f"hsncp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hsncp_{st.steps}")
            st.regs[0] = bv64(HSTOR_ENT_SIZE)
        else:
            raise AssertionError(target)

    def post(e: SymState, x: SymState) -> z3.BoolRef:
        cur = e.regs[4]
        return z3.And(
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
            z3.ULE(x.mem.load(cur + bv64(16), 8), e.regs[1]),
            z3.ULE(x.mem.load(cur + bv64(24), 8), e.regs[3]),
        )

    return ProofSpec(
        name="mako_trie_hcur_stor_next_inner",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lhsn_loop",
            invariant=inv,
            variant=lambda e, st: (st.regs[22] - st.regs[25]) + (st.regs[24] - st.regs[26]),
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=post,
    )


register_spec(_spec_hcur_stor_next_inner())


# ---------------------------------------------------------------------------
# 16b. mako_trie_hcur_stor_next(cur, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hcur_stor_next() -> ProofSpec:
    def setup(st: SymState) -> None:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        st.regions.extend([
            MemRegion("cur", cur, bv64(HSCUR_SIZE), writable=True),
            MemRegion("out", st.regs[1], bv64(HSTOR_ENT_SIZE), writable=True),
            MemRegion("base", bp, z3.If(bp == bv64(0), bv64(0), bv64(HSTATE_SIZE)), writable=False),
            MemRegion("ov", op, z3.If(op == bv64(0), bv64(0), bv64(HSTATE_SIZE)), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        return z3.And(
            z3.Implies(bp != bv64(0), _pre_hs_slot(st, bp)),
            z3.Implies(op != bv64(0), _pre_hs_slot(st, op)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hcur_stor_next_inner":
            raise AssertionError(target)
        saved = _preserve_stack(st, 2)
        obs.append(("hsn_in", _guard(st, z3.And(
            z3.ULE(st.regs[1], _MAX_CAP),
            z3.ULE(st.regs[3], _MAX_CAP),
            st.regs[4] == st.regions[0].base,
            st.regs[5] == st.regions[1].base,
        ))))
        st.mem = _restore_stack(z3.Array(f"hsni_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hsni_{st.steps}")
        r = _fresh("hsn_r")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hcur_stor_next",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_hcur_stor_next())


# ---------------------------------------------------------------------------
# 17. mako_trie_hcur_stor_seek(cur, slot_hash, out_ent) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hcur_stor_seek() -> ProofSpec:
    def setup(st: SymState) -> None:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        st.regions.extend([
            MemRegion("cur", cur, bv64(HSCUR_SIZE), writable=True),
            MemRegion("slot", st.regs[1], bv64(32), writable=False),
            MemRegion("out", st.regs[2], bv64(HSTOR_ENT_SIZE), writable=True),
            MemRegion("base", bp, bv64(HSTATE_SIZE), writable=False),
            MemRegion("ov", op, bv64(HSTATE_SIZE), writable=False),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        cur = st.regs[0]
        bp = load_le(st.mem.base, cur + bv64(0), 8)
        op = load_le(st.mem.base, cur + bv64(8), 8)
        return z3.And(
            _pairwise_disjoint([
                (cur, bv64(HSCUR_SIZE)),
                (st.regs[1], bv64(32)),
                (st.regs[2], bv64(HSTOR_ENT_SIZE)),
            ]),
            z3.Implies(bp != bv64(0), _disjoint(cur, bv64(HSCUR_SIZE), bp, bv64(HSTATE_SIZE))),
            z3.Implies(op != bv64(0), _disjoint(cur, bv64(HSCUR_SIZE), op, bv64(HSTATE_SIZE))),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 8)
        if target == "mako_trie_hstate_slot_lb":
            obs.append((f"hss_lb_{st.steps}", _guard(st, z3.And(
                z3.Or(st.regs[0] == st.regions[3].base, st.regs[0] == st.regions[4].base),
                st.regs[1] == st.regions[0].base + bv64(48),
                st.regs[2] == st.regions[1].base,
            ))))
            clobber_caller_saved(st, f"hsslb_{st.steps}")
            st.regs[0] = _fresh("hss_idx")
        elif target == "mako_trie_hcur_stor_next":
            obs.append(("hss_next", _guard(st, z3.And(
                st.regs[0] == st.regions[0].base, st.regs[1] == st.regions[2].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"hssn_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hssn_{st.steps}")
            r = _fresh("hss_r")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hcur_stor_seek",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
    )


register_spec(_spec_hcur_stor_seek())


# ---------------------------------------------------------------------------
# 18. mako_trie_hcur_stor_is_empty(cur) -> 0 | 1 (preserves cur->base_pos/ov_pos!)
# ---------------------------------------------------------------------------
def _spec_stor_is_empty() -> ProofSpec:
    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_hcur_stor_seek":
            raise AssertionError(target)
        saved = _preserve_stack(st, 6)
        obs.append(("hsie_sk", _guard(st, z3.And(
            st.regs[0] == st.regions[0].base,
            st.regs[1] == st.sp + bv64(48),
            st.regs[2] == st.sp + bv64(80),
        ))))
        st.mem = _restore_stack(z3.Array(f"hsie_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hsie_{st.steps}")
        r = _fresh("hsie_r")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    return ProofSpec(
        name="mako_trie_hcur_stor_is_empty",
        setup=lambda st: st.regions.append(
            MemRegion("cur", st.regs[0], bv64(HSCUR_SIZE), writable=True),
        ),
        call_handler=ch,
        postcond=lambda e, x: z3.And(
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
            x.mem.load(e.regs[0] + bv64(16), 8) == e.mem.load(e.regs[0] + bv64(16), 8),
            x.mem.load(e.regs[0] + bv64(24), 8) == e.mem.load(e.regs[0] + bv64(24), 8),
        ),
    )


register_spec(_spec_stor_is_empty())


# ---------------------------------------------------------------------------
# 19. mako_trie_hacc_is_empty(acc) -> 0 | 1
# ---------------------------------------------------------------------------
def _spec_hacc_is_empty() -> ProofSpec:
    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 4)
        if target == "mako_u256_is_zero":
            obs.append(("haie_iz", _guard(st, st.regs[0] == st.regions[0].base + bv64(48))))
            clobber_caller_saved(st, f"haiez_{st.steps}")
            r = _fresh("haie_z")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_db_empty_code_hash":
            obs.append(("haie_ech", _guard(st, st.regs[0] == st.sp + bv64(32))))
            st.mem = _restore_stack(z3.Array(f"haiee_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"haiee_{st.steps}")
        elif target == "mako_trie_eq32":
            obs.append(("haie_eq", _guard(st, z3.And(
                st.regs[0] == st.regions[0].base + bv64(80),
                st.regs[1] == st.sp + bv64(32),
            ))))
            clobber_caller_saved(st, f"haieq_{st.steps}")
            r = _fresh("haie_q")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hacc_is_empty",
        setup=lambda st: st.regions.append(
            MemRegion("acc", st.regs[0], bv64(HACC_ENT_SIZE), writable=False),
        ),
        call_handler=ch,
        postcond=lambda e, x: z3.If(
            e.mem.load(e.regs[0] + bv64(32), 8) != bv64(0),
            x.regs[0] == bv64(0),
            z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(1)),
        ),
    )


register_spec(_spec_hacc_is_empty())


# ---------------------------------------------------------------------------
# 20. mako_trie_hacc_encode_rlp(acc, sroot, dst, cap) -> 70..110 | BOUNDS
# ---------------------------------------------------------------------------
def _spec_hacc_encode_rlp() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("acc", st.regs[0], bv64(HACC_ENT_SIZE), writable=False),
            MemRegion("sroot", st.regs[1], bv64(32), writable=False),
            MemRegion("dst", st.regs[2], st.regs[3], writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(st.regs[3], bv64(1 << 20)),
            _pairwise_disjoint([
                (st.regs[0], bv64(HACC_ENT_SIZE)),
                (st.regs[1], bv64(32)),
                (st.regs[2], st.regs[3]),
            ]),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 8)
        stk = MemRegion("stk", st.sp, bv64(192), writable=True)
        if target == "mako_rlp_encode_u64":
            obs.append(("haer_u64", _guard(st, _in_reg(st.regs[0], st.regs[1], stk))))
            st.mem = _restore_stack(z3.Array(f"haer64_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"haer64_{st.steps}")
            r = _fresh("haer_n")
            st.path_conds.append(z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(9))))
            st.regs[0] = r
        elif target == "mako_rlp_encode_u256":
            obs.append(("haer_u256", _guard(st, z3.And(
                _in_reg(st.regs[0], st.regs[1], stk),
                st.regs[2] == st.regions[0].base + bv64(48),
            ))))
            st.mem = _restore_stack(z3.Array(f"haer256_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"haer256_{st.steps}")
            r = _fresh("haer_b")
            st.path_conds.append(z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(33))))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            obs.append((f"haer_cpy_{st.steps}", _guard(st, z3.And(
                z3.Or(
                    _in_reg(st.regs[0], st.regs[2], stk),
                    _in_reg(st.regs[0], st.regs[2], st.regions[2]),
                ),
                z3.Or(
                    _in_reg(st.regs[1], st.regs[2], stk),
                    _in_reg(st.regs[1], st.regs[2], st.regions[0]),
                    _in_reg(st.regs[1], st.regs[2], st.regions[1]),
                ),
            ))))
            st.mem = _restore_stack(z3.Array(f"haercp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"haercp_{st.steps}")
            st.regs[0] = st.regs[2]
        else:
            raise AssertionError(target)

    return ProofSpec(
        name="mako_trie_hacc_encode_rlp",
        setup=setup,
        precond=pre,
        call_handler=ch,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
            z3.And(z3.UGE(x.regs[0], bv64(70)), z3.ULE(x.regs[0], bv64(110))),
        ),
    )


register_spec(_spec_hacc_encode_rlp())


# ---------------------------------------------------------------------------
# 21. mako_trie_hcur_storage_root(base, overlay, addr_hash, out_root, hb) -> OK | err
# ---------------------------------------------------------------------------
def _spec_hcur_storage_root() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("base", st.regs[0], bv64(HSTATE_SIZE), writable=False),
            MemRegion("ov", st.regs[1], bv64(HSTATE_SIZE), writable=False),
            MemRegion("addr", st.regs[2], bv64(32), writable=False),
            MemRegion("out", st.regs[3], bv64(32), writable=True),
            MemRegion("hb", st.regs[4], bv64(TRIE_BLD_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        bl = z3.If(st.regs[0] == bv64(0), bv64(0), load_le(st.mem.base, st.regs[0] + bv64(40), 8))
        ol = z3.If(st.regs[1] == bv64(0), bv64(0), load_le(st.mem.base, st.regs[1] + bv64(40), 8))
        return z3.And(
            z3.ULE(bl, _MAX_CAP), z3.ULE(ol, _MAX_CAP),
            _pairwise_disjoint([
                (st.regs[2], bv64(32)),
                (st.regs[3], bv64(32)),
                (st.regs[4], bv64(TRIE_BLD_SIZE)),
            ]),
        )

    def _bl_ol(e: SymState) -> Tuple[z3.BitVecRef, z3.BitVecRef]:
        bl = z3.If(e.regs[0] == bv64(0), bv64(0), load_le(e.mem.base, e.regs[0] + bv64(40), 8))
        ol = z3.If(e.regs[1] == bv64(0), bv64(0), load_le(e.mem.base, e.regs[1] + bv64(40), 8))
        return bl, ol

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        bl, ol = _bl_ol(e)
        bpos = st.mem.load(st.sp + bv64(48 + 16), 8)
        opos = st.mem.load(st.sp + bv64(48 + 24), 8)
        return z3.And(
            st.regs[19] == e.regs[3],
            st.regs[20] == e.regs[4],
            z3.Or(st.regs[21] == bv64(0), st.regs[21] == bv64(1)),
            z3.ULE(bpos, bl),
            z3.ULE(opos, ol),
            *_saved_frame(e, st, 448, (19, 20, 21, 22)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 6)
        bpos_old = st.mem.load(st.sp + bv64(64), 8)
        opos_old = st.mem.load(st.sp + bv64(72), 8)
        m0 = z3.Array("mem_0", BV64, BV8)
        bp_base = st.regions[0].base
        op_base = st.regions[1].base
        bl = z3.If(bp_base == bv64(0), bv64(0), load_le(m0, bp_base + bv64(40), 8))
        ol = z3.If(op_base == bv64(0), bv64(0), load_le(m0, op_base + bv64(40), 8))
        stk = MemRegion("stk", st.sp, bv64(448), writable=True)
        if target == "mako_trie_hcur_stor_init":
            obs.append(("hsr_init", _guard(st, st.regs[0] == st.sp + bv64(48))))
            m = _restore_stack(z3.Array(f"hsri_{st.steps}", BV64, BV8), st.sp, saved)
            nb, no = _fresh("hsri_b"), _fresh("hsri_o")
            st.path_conds.append(z3.And(z3.ULE(nb, bl), z3.ULE(no, ol)))
            m = m.store(st.sp + bv64(64), nb, 8).store(st.sp + bv64(72), no, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsri_{st.steps}")
        elif target == "mako_trie_builder_init":
            obs.append(("hsr_bi", _guard(st, st.regs[0] == st.regions[4].base)))
            m = _restore_stack(z3.Array(f"hsrbi_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(64), bpos_old, 8).store(st.sp + bv64(72), opos_old, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsrbi_{st.steps}")
        elif target == "mako_trie_hcur_stor_next":
            obs.append(("hsr_nx", _guard(st, z3.And(
                st.regs[0] == st.sp + bv64(48), st.regs[1] == st.sp + bv64(128),
            ))))
            m = _restore_stack(z3.Array(f"hsrnx_{st.steps}", BV64, BV8), st.sp, saved)
            r = _fresh("hsr_has")
            nb, no = _fresh("hsr_nb"), _fresh("hsr_no")
            rem_old = (bl - bpos_old) + (ol - opos_old)
            rem_new = (bl - nb) + (ol - no)
            st.path_conds.append(z3.And(
                z3.Or(r == bv64(0), r == bv64(1)),
                z3.ULE(nb, bl), z3.ULE(no, ol),
                z3.Implies(r == bv64(1), z3.ULT(rem_new, rem_old)),
            ))
            m = m.store(st.sp + bv64(64), nb, 8).store(st.sp + bv64(72), no, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsrnx_{st.steps}")
            st.regs[0] = r
        elif target == "mako_trie_key_to_nibbles":
            obs.append(("hsr_nibs", _guard(st, z3.And(
                st.regs[0] == st.sp + bv64(256),
                st.regs[1] == st.sp + bv64(128 + 32),
                st.regs[2] == bv64(32),
            ))))
            m = _restore_stack(z3.Array(f"hsrk_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(64), bpos_old, 8).store(st.sp + bv64(72), opos_old, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsrk_{st.steps}")
        elif target == "mako_rlp_encode_u256":
            obs.append(("hsr_rlp", _guard(st, z3.And(
                _in_reg(st.regs[0], st.regs[1], stk),
                st.regs[2] == st.sp + bv64(128 + 64),
            ))))
            m = _restore_stack(z3.Array(f"hsrr_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(64), bpos_old, 8).store(st.sp + bv64(72), opos_old, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsrr_{st.steps}")
            r = _fresh("hsr_rl")
            st.path_conds.append(z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(33))))
            st.regs[0] = r
        elif target == "mako_trie_builder_add":
            obs.append(("hsr_add", _guard(st, z3.And(
                st.regs[0] == st.regions[4].base,
                st.regs[1] == st.sp + bv64(256),
                st.regs[2] == bv64(64),
                _in_reg(st.regs[3], st.regs[4], stk),
            ))))
            m = _restore_stack(z3.Array(f"hsra_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(64), bpos_old, 8).store(st.sp + bv64(72), opos_old, 8)
            st.mem = m
            clobber_caller_saved(st, f"hsra_{st.steps}")
            r = _fresh("hsr_ar")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS),
            ))
            st.regs[0] = r
        elif target == "mako_trie_builder_finish":
            obs.append(("hsr_fin", _guard(st, z3.And(
                st.regs[0] == st.regions[4].base, st.regs[1] == st.regions[3].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"hsrf_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hsrf_{st.steps}")
            r = _fresh("hsr_fr")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    def variant(e: SymState, st: SymState) -> z3.BitVecRef:
        bl, ol = _bl_ol(e)
        return (bl - st.mem.load(st.sp + bv64(64), 8)) + (ol - st.mem.load(st.sp + bv64(72), 8))

    return ProofSpec(
        name="mako_trie_hcur_storage_root",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lhsr_loop",
            invariant=inv,
            variant=variant,
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
        stack_limit=512,
    )


register_spec(_spec_hcur_storage_root())


# ---------------------------------------------------------------------------
# 22. mako_trie_hcur_state_root(base, overlay, out_root, acc_hb, stor_hb) -> OK | err
# ---------------------------------------------------------------------------
def _spec_hcur_state_root() -> ProofSpec:
    def setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("base", st.regs[0], bv64(HSTATE_SIZE), writable=False),
            MemRegion("ov", st.regs[1], bv64(HSTATE_SIZE), writable=False),
            MemRegion("out", st.regs[2], bv64(32), writable=True),
            MemRegion("acc_hb", st.regs[3], bv64(TRIE_BLD_SIZE), writable=True),
            MemRegion("stor_hb", st.regs[4], bv64(TRIE_BLD_SIZE), writable=True),
        ])

    def pre(st: SymState) -> z3.BoolRef:
        bl = z3.If(st.regs[0] == bv64(0), bv64(0), load_le(st.mem.base, st.regs[0] + bv64(16), 8))
        ol = z3.If(st.regs[1] == bv64(0), bv64(0), load_le(st.mem.base, st.regs[1] + bv64(16), 8))
        return z3.And(
            z3.ULE(bl, _MAX_CAP), z3.ULE(ol, _MAX_CAP),
            _pairwise_disjoint([
                (st.regs[2], bv64(32)),
                (st.regs[3], bv64(TRIE_BLD_SIZE)),
                (st.regs[4], bv64(TRIE_BLD_SIZE)),
            ]),
        )

    def _bl_ol(e: SymState) -> Tuple[z3.BitVecRef, z3.BitVecRef]:
        bl = z3.If(e.regs[0] == bv64(0), bv64(0), load_le(e.mem.base, e.regs[0] + bv64(16), 8))
        ol = z3.If(e.regs[1] == bv64(0), bv64(0), load_le(e.mem.base, e.regs[1] + bv64(16), 8))
        return bl, ol

    def inv(e: SymState, st: SymState) -> z3.BoolRef:
        bl, ol = _bl_ol(e)
        bpos = st.mem.load(st.sp + bv64(80 + 16), 8)
        opos = st.mem.load(st.sp + bv64(80 + 24), 8)
        return z3.And(
            st.regs[19] == e.regs[0],
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            st.regs[22] == e.regs[3],
            st.regs[23] == e.regs[4],
            z3.Or(st.regs[24] == bv64(0), st.regs[24] == bv64(1)),
            z3.ULE(bpos, bl),
            z3.ULE(opos, ol),
            *_saved_frame(e, st, 592, (19, 20, 21, 22, 23, 24, 25)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        saved = _preserve_stack(st, 10)
        bpos_old = st.mem.load(st.sp + bv64(96), 8)
        opos_old = st.mem.load(st.sp + bv64(104), 8)
        m0 = z3.Array("mem_0", BV64, BV8)
        bp_base = st.regions[0].base
        op_base = st.regions[1].base
        bl = z3.If(bp_base == bv64(0), bv64(0), load_le(m0, bp_base + bv64(16), 8))
        ol = z3.If(op_base == bv64(0), bv64(0), load_le(m0, op_base + bv64(16), 8))
        stk = MemRegion("stk", st.sp, bv64(592), writable=True)

        def _keep_cur(tag: str) -> None:
            m = _restore_stack(z3.Array(f"{tag}_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(96), bpos_old, 8).store(st.sp + bv64(104), opos_old, 8)
            st.mem = m
            clobber_caller_saved(st, f"{tag}_{st.steps}")

        if target == "mako_trie_hcur_acc_init":
            obs.append(("hstr_ai", _guard(st, st.regs[0] == st.sp + bv64(80))))
            m = _restore_stack(z3.Array(f"hstrai_{st.steps}", BV64, BV8), st.sp, saved)
            m = m.store(st.sp + bv64(96), bv64(0), 8).store(st.sp + bv64(104), bv64(0), 8)
            st.mem = m
            clobber_caller_saved(st, f"hstrai_{st.steps}")
        elif target == "mako_trie_builder_init":
            obs.append(("hstr_bi", _guard(st, st.regs[0] == st.regions[3].base)))
            _keep_cur("hstrbi")
        elif target == "mako_trie_hcur_acc_next":
            obs.append(("hstr_nx", _guard(st, z3.And(
                st.regs[0] == st.sp + bv64(80), st.regs[1] == st.sp + bv64(112),
            ))))
            m = _restore_stack(z3.Array(f"hstrnx_{st.steps}", BV64, BV8), st.sp, saved)
            r = _fresh("hstr_has")
            nb, no = _fresh("hstr_nb"), _fresh("hstr_no")
            rem_old = (bl - bpos_old) + (ol - opos_old)
            rem_new = (bl - nb) + (ol - no)
            st.path_conds.append(z3.And(
                z3.Or(r == bv64(0), r == bv64(1)),
                z3.ULE(nb, bl), z3.ULE(no, ol),
                z3.Implies(r == bv64(1), z3.ULT(rem_new, rem_old)),
            ))
            m = m.store(st.sp + bv64(96), nb, 8).store(st.sp + bv64(104), no, 8)
            st.mem = m
            clobber_caller_saved(st, f"hstrnx_{st.steps}")
            st.regs[0] = r
        elif target == "mako_trie_hacc_is_empty":
            obs.append(("hstr_emp", _guard(st, st.regs[0] == st.sp + bv64(112))))
            clobber_caller_saved(st, f"hstrem_{st.steps}")
            r = _fresh("hstr_e")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_hcur_storage_root":
            obs.append(("hstr_sr", _guard(st, z3.And(
                st.regs[2] == st.sp + bv64(112),
                st.regs[3] == st.sp + bv64(240),
                st.regs[4] == st.regions[4].base,
            ))))
            _keep_cur("hstrsr")
            r = _fresh("hstr_srr")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS),
            ))
            st.regs[0] = r
        elif target == "mako_trie_hacc_encode_rlp":
            obs.append(("hstr_enc", _guard(st, z3.And(
                st.regs[0] == st.sp + bv64(112),
                st.regs[1] == st.sp + bv64(240),
                _in_reg(st.regs[2], st.regs[3], stk),
            ))))
            _keep_cur("hstrenc")
            r = _fresh("hstr_rl")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_ERR_BOUNDS),
                z3.And(z3.UGE(r, bv64(70)), z3.ULE(r, bv64(110))),
            ))
            st.regs[0] = r
        elif target == "mako_trie_key_to_nibbles":
            obs.append(("hstr_nibs", _guard(st, z3.And(
                st.regs[0] == st.sp + bv64(272),
                st.regs[1] == st.sp + bv64(112),
                st.regs[2] == bv64(32),
            ))))
            _keep_cur("hstrk")
        elif target == "mako_trie_builder_add":
            obs.append(("hstr_add", _guard(st, z3.And(
                st.regs[0] == st.regions[3].base,
                st.regs[1] == st.sp + bv64(272),
                st.regs[2] == bv64(64),
                _in_reg(st.regs[3], st.regs[4], stk),
            ))))
            _keep_cur("hstra")
            r = _fresh("hstr_ar")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS),
            ))
            st.regs[0] = r
        elif target == "mako_trie_builder_finish":
            obs.append(("hstr_fin", _guard(st, z3.And(
                st.regs[0] == st.regions[3].base, st.regs[1] == st.regions[2].base,
            ))))
            st.mem = _restore_stack(z3.Array(f"hstrf_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hstrf_{st.steps}")
            r = _fresh("hstr_fr")
            st.path_conds.append(z3.Or(
                r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS),
            ))
            st.regs[0] = r
        else:
            raise AssertionError(target)

    def variant(e: SymState, st: SymState) -> z3.BitVecRef:
        bl, ol = _bl_ol(e)
        return (bl - st.mem.load(st.sp + bv64(96), 8)) + (ol - st.mem.load(st.sp + bv64(104), 8))

    return ProofSpec(
        name="mako_trie_hcur_state_root",
        setup=setup,
        precond=pre,
        loops=(LoopInvariant(
            label=".Lhstr_loop",
            invariant=inv,
            variant=variant,
            havoc_regs=_ALL_CALLER + (19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),),
        call_handler=ch,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(MAKO_OK),
            x.regs[0] == bv64(MAKO_ERR_INVALID),
            x.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
        stack_limit=640,
    )


register_spec(_spec_hcur_state_root())
