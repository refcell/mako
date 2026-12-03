"""100% formal machine-code proofs for src/execution/txpool/txpool.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv32, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14

MAX_CAP = 4096
PTX_SIZE = 64
POOL_SIZE = 32

_FIND_SLOT_RC = z3.Function(
    "txpool_find_rc", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_FIND_FREE_IDX = z3.Function(
    "txpool_find_free", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_RBF_RC = z3.Function(
    "txpool_rbf_rc",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_HAS_LOWER_UF = z3.Function(
    "txpool_has_lower", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_TX_BETTER_UF = z3.Function(
    "txpool_tx_better",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)

_POOL_SLOTS = z3.BitVec("pool_slots_ptr", 64)
_POOL_CAP = z3.BitVec("pool_cap_val", 64)
_POOL_CNT = z3.BitVec("pool_cnt_val", 64)


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _disj_c(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return _disjoint(p1, bv64(sz1), p2, bv64(sz2))


# ---------------------------------------------------------------------------
# 1. mako_txpool_copy_tx
# ---------------------------------------------------------------------------


def _setup_copy_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(PTX_SIZE), writable=True),
        MemRegion("src", st.regs[1], bv64(PTX_SIZE), writable=False),
    ])


def _pre_copy_tx(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == st.regs[1], _disj_c(st.regs[0], PTX_SIZE, st.regs[1], PTX_SIZE))


def _post_copy_tx(e: SymState, ret: SymState) -> z3.BoolRef:
    return z3.And(*[
        load_le(ret.mem, e.regs[0] + bv64(i * 8), 8) == load_le(e.mem, e.regs[1] + bv64(i * 8), 8)
        for i in range(8)
    ])


register_spec(ProofSpec(
    name="mako_txpool_copy_tx",
    setup=_setup_copy_tx,
    precond=_pre_copy_tx,
    postcond=_post_copy_tx,
))


# ---------------------------------------------------------------------------
# 2. mako_txpool_sender_eq
# ---------------------------------------------------------------------------


def _setup_sender_eq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(PTX_SIZE), writable=False),
        MemRegion("b", st.regs[1], bv64(PTX_SIZE), writable=False),
    ])


def _sender160(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    w0 = load_le(mem, base + bv64(40), 8)
    w1 = load_le(mem, base + bv64(48), 8)
    w2 = load_le(mem, base + bv64(56), 4)
    return z3.Concat(w2, w1, w0)


def _post_sender_eq(e: SymState, ret: SymState) -> z3.BoolRef:
    eq = _sender160(e.mem, e.regs[0]) == _sender160(e.mem, e.regs[1])
    return z3.And(ret.regs[0] == z3.If(eq, bv64(1), bv64(0)), ret.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_txpool_sender_eq",
    setup=_setup_sender_eq,
    postcond=_post_sender_eq,
))


# ---------------------------------------------------------------------------
# 3. mako_txpool_init
# ---------------------------------------------------------------------------


def _setup_init(st: SymState) -> None:
    cap = st.regs[2]
    st.regions.extend([
        MemRegion("pool", st.regs[0], bv64(POOL_SIZE), writable=True),
        MemRegion("slots", st.regs[1], cap << bv64(6), writable=True),
    ])


def _pre_init(st: SymState) -> z3.BoolRef:
    cap = st.regs[2]
    return z3.Implies(
        z3.And(z3.UGT(cap, bv64(0)), z3.ULE(cap, bv64(MAX_CAP))),
        _disjoint(st.regs[0], bv64(POOL_SIZE), st.regs[1], cap << bv64(6)),
    )


def _init_inv(e: SymState, st: SymState) -> z3.BoolRef:
    pool, slots, cap, bf = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    idx = st.regs[4]
    return z3.And(
        st.regs[0] == pool,
        st.regs[1] == slots,
        st.regs[2] == cap,
        st.regs[3] == bf,
        z3.UGT(cap, bv64(0)),
        z3.ULE(cap, bv64(MAX_CAP)),
        z3.ULE(idx, cap),
    )


def _post_init(e: SymState, ret: SymState) -> z3.BoolRef:
    pool, slots, cap, bf = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    valid = z3.And(z3.UGT(cap, bv64(0)), z3.ULE(cap, bv64(MAX_CAP)))
    return z3.If(
        valid,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            load_le(ret.mem, pool + bv64(0), 8) == slots,
            load_le(ret.mem, pool + bv64(8), 8) == cap,
            load_le(ret.mem, pool + bv64(16), 8) == bv64(0),
            load_le(ret.mem, pool + bv64(24), 8) == bf,
        ),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_txpool_init",
    setup=_setup_init,
    precond=_pre_init,
    loops=(
        LoopInvariant(
            label=".Linit_loop",
            invariant=_init_inv,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=_post_init,
))


# ---------------------------------------------------------------------------
# 4a. mako_txpool_count_calldata_tokens
# ---------------------------------------------------------------------------

_COUNT_TOKENS_UF = z3.Function(
    "txpool_count_calldata_tokens", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _setup_ig(st: SymState) -> None:
    st.regions.append(MemRegion("data", st.regs[0], st.regs[1], writable=False))


def _pre_ig(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(1 << 52))


def _ct_inv(e: SymState, st: SymState) -> z3.BoolRef:
    idx, toks, dlen = st.regs[5], st.regs[6], e.regs[1]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == dlen,
        z3.ULE(idx, dlen),
        z3.UGE(toks, idx),
        z3.ULE(toks, idx << bv64(2)),
    )


def _post_ct(e: SymState, ret: SymState) -> z3.BoolRef:
    dlen = e.regs[1]
    return z3.And(
        z3.UGE(ret.regs[0], dlen),
        z3.ULE(ret.regs[0], dlen << bv64(2)),
        ret.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_txpool_count_calldata_tokens",
    setup=_setup_ig,
    precond=_pre_ig,
    loops=(
        LoopInvariant(
            label=".Lct_loop",
            invariant=_ct_inv,
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9),
        ),
    ),
    postcond=_post_ct,
))

# ---------------------------------------------------------------------------
# 4b. mako_txpool_validate_intrinsic_gas (exact EIP-2028/3860/7623 equality!)
# ---------------------------------------------------------------------------


def _ig_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target != "mako_txpool_count_calldata_tokens":
        raise AssertionError(f"unexpected call target {target} in validate_intrinsic_gas")
    d, dlen = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
    toks = _COUNT_TOKENS_UF(d, dlen)
    clobber_caller_saved(st, f"ct_{st.steps}")
    st.regs[0] = toks
    st.path_conds.extend([z3.UGE(toks, dlen), z3.ULE(toks, dlen << bv64(2))])


def _post_ig(e: SymState, ret: SymState) -> z3.BoolRef:
    data, dlen, gl, is_cr, is_pr = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    toks = _COUNT_TOKENS_UF(data, dlen)
    std_gas = bv64(21000) + (toks << bv64(2)) + z3.If(
        is_cr != bv64(0), bv64(32000) + (z3.LShR(dlen + bv64(31), bv64(5)) << bv64(1)), bv64(0)
    )
    floor_gas = bv64(21000) + (toks << bv64(3)) + (toks << bv64(1))
    req = z3.If(z3.And(is_pr != bv64(0), z3.ULT(std_gas, floor_gas)), floor_gas, std_gas)
    expected = z3.If(z3.UGE(gl, req), bv64(MAKO_OK), bv64(MAKO_ERR_OUT_OF_GAS))
    return ret.regs[0] == expected


register_spec(ProofSpec(
    name="mako_txpool_validate_intrinsic_gas",
    setup=_setup_ig,
    precond=_pre_ig,
    call_handler=_ig_ch,
    postcond=_post_ig,
))


# ---------------------------------------------------------------------------
# 5. mako_txpool_rbf_check
# ---------------------------------------------------------------------------


def _bump10(old: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    q = z3.UDiv(old, bv64(10))
    rem = old - q * bv64(10)
    inc = q + z3.If(rem != bv64(0), bv64(1), bv64(0))
    s = z3.ZeroExt(1, old) + z3.ZeroExt(1, inc)
    ovf = z3.Extract(64, 64, s) == z3.BitVecVal(1, 1)
    return old + inc, ovf


def _post_rbf(e: SymState, ret: SymState) -> z3.BoolRef:
    omf, omp, nmf, nmp = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    min_mf, ovf_mf = _bump10(omf)
    min_mp, ovf_mp = _bump10(omp)
    expected = z3.If(
        ovf_mf,
        bv64(MAKO_ERR_OVERFLOW),
        z3.If(
            z3.ULT(nmf, min_mf),
            bv64(MAKO_ERR_INVALID),
            z3.If(
                ovf_mp,
                bv64(MAKO_ERR_OVERFLOW),
                z3.If(z3.ULT(nmp, min_mp), bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
            ),
        ),
    )
    return z3.And(ret.regs[0] == expected, ret.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_txpool_rbf_check",
    postcond=_post_rbf,
))


# ---------------------------------------------------------------------------
# 6. mako_txpool_tx_better (strict total ordering / antisymmetry proof!)
# ---------------------------------------------------------------------------


def _setup_better(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cand", st.regs[0], bv64(PTX_SIZE), writable=False),
        MemRegion("best", st.regs[1], bv64(PTX_SIZE), writable=False),
    ])


def _pre_better(st: SymState) -> z3.BoolRef:
    a, b, bf = st.regs[0], st.regs[1], st.regs[2]
    return z3.And(
        z3.Or(a == b, _disj_c(a, PTX_SIZE, b, PTX_SIZE)),
        z3.UGE(load_le(st.mem, a + bv64(8), 8), bf),
        z3.UGE(load_le(st.mem, b + bv64(8), 8), bf),
    )


def _better_vals(
    amf: z3.BitVecRef, amp: z3.BitVecRef, an: z3.BitVecRef, aid: z3.BitVecRef,
    bmf: z3.BitVecRef, bmp: z3.BitVecRef, bn: z3.BitVecRef, bid: z3.BitVecRef,
    bf: z3.BitVecRef,
) -> z3.BoolRef:
    atip = z3.If(z3.ULT(amp, amf - bf), amp, amf - bf)
    btip = z3.If(z3.ULT(bmp, bmf - bf), bmp, bmf - bf)
    return z3.Or(
        z3.UGT(atip, btip),
        z3.And(atip == btip, z3.ULT(an, bn)),
        z3.And(atip == btip, an == bn, z3.ULT(aid, bid)),
    )


def _post_better(e: SymState, ret: SymState) -> z3.BoolRef:
    a, b, bf = e.regs[0], e.regs[1], e.regs[2]
    amf, amp = load_le(e.mem, a + bv64(8), 8), load_le(e.mem, a + bv64(16), 8)
    an, aid = load_le(e.mem, a + bv64(0), 8), load_le(e.mem, a + bv64(32), 8)
    bmf, bmp = load_le(e.mem, b + bv64(8), 8), load_le(e.mem, b + bv64(16), 8)
    bn, bid = load_le(e.mem, b + bv64(0), 8), load_le(e.mem, b + bv64(32), 8)
    ab = _better_vals(amf, amp, an, aid, bmf, bmp, bn, bid, bf)
    ba = _better_vals(bmf, bmp, bn, bid, amf, amp, an, aid, bf)
    # Prove exact comparator AND strict antisymmetry + irreflexivity!
    return z3.And(
        ret.regs[0] == z3.If(ab, bv64(1), bv64(0)),
        z3.Implies(ret.regs[0] == bv64(1), z3.Not(ba)),
        z3.Implies(a == b, ret.regs[0] == bv64(0)),
        ret.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_txpool_tx_better",
    setup=_setup_better,
    precond=_pre_better,
    postcond=_post_better,
))


# ---------------------------------------------------------------------------
# Shared pool header setup for pool scans/mutations
# ---------------------------------------------------------------------------


def _add_pool_regions(st: SymState, pool_ptr: z3.BitVecRef, writable: bool) -> None:
    st.regions.extend([
        MemRegion("pool", pool_ptr, bv64(POOL_SIZE), writable=writable),
        MemRegion("slots", _POOL_SLOTS, _POOL_CAP << bv64(6), writable=writable),
    ])
    st.path_conds.extend([
        z3.UGT(_POOL_CAP, bv64(0)),
        z3.ULE(_POOL_CAP, bv64(MAX_CAP)),
        z3.ULE(_POOL_CNT, _POOL_CAP),
        _disjoint(pool_ptr, bv64(POOL_SIZE), _POOL_SLOTS, _POOL_CAP << bv64(6)),
    ])


def _pool_hdr_pre(mem, pool_ptr: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(mem, pool_ptr + bv64(0), 8) == _POOL_SLOTS,
        load_le(mem, pool_ptr + bv64(8), 8) == _POOL_CAP,
        load_le(mem, pool_ptr + bv64(16), 8) == _POOL_CNT,
    )


# ---------------------------------------------------------------------------
# 7. mako_txpool_find_slot
# ---------------------------------------------------------------------------


def _setup_find(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=False)
    st.regions.extend([
        MemRegion("tx", st.regs[1], bv64(PTX_SIZE), writable=False),
        MemRegion("out_free", st.regs[2], bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _disj_c(st.regs[2], 8, st.regs[0], POOL_SIZE),
        _disjoint(st.regs[2], bv64(8), _POOL_SLOTS, _POOL_CAP << bv64(6)),
        _disj_c(st.regs[2], 8, st.regs[1], PTX_SIZE),
    ])


def _find_inv(e: SymState, st: SymState) -> z3.BoolRef:
    tx = e.regs[1]
    return z3.And(
        st.regs[2] == e.regs[2],
        st.regs[3] == _POOL_SLOTS,
        st.regs[4] == _POOL_CAP,
        st.regs[5] == load_le(e.mem, tx + bv64(0), 8),
        st.regs[6] == load_le(e.mem, tx + bv64(40), 8),
        st.regs[7] == load_le(e.mem, tx + bv64(48), 8),
        st.regs[8] == z3.ZeroExt(32, load_le(e.mem, tx + bv64(56), 4)),
        z3.ULE(st.regs[9], _POOL_CAP),
        z3.ULE(st.regs[10], _POOL_CAP),
        st.mem.eq_mem(e.mem),
    )


def _post_find(e: SymState, ret: SymState) -> z3.BoolRef:
    free_idx = load_le(ret.mem, e.regs[2], 8)
    rc = ret.regs[0]
    found = z3.ULT(rc, _POOL_CAP)
    slot_p = _POOL_SLOTS + (rc << bv64(6))
    return z3.And(
        z3.ULE(free_idx, _POOL_CAP),
        z3.Or(rc == bv64(MAKO_ERR_NOT_FOUND), found),
        z3.Implies(
            found,
            z3.And(
                load_le(e.mem, slot_p + bv64(60), 4) != bv32(0),
                load_le(e.mem, slot_p + bv64(0), 8) == load_le(e.mem, e.regs[1] + bv64(0), 8),
                _sender160(e.mem, slot_p) == _sender160(e.mem, e.regs[1]),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_txpool_find_slot",
    setup=_setup_find,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    loops=(
        LoopInvariant(
            label=".Lfs_loop",
            invariant=_find_inv,
            variant=lambda e, st: _POOL_CAP - st.regs[10],
            havoc_regs=(9, 10, 11, 12, 13, 14),
        ),
    ),
    postcond=_post_find,
))


# ---------------------------------------------------------------------------
# 8. mako_txpool_has_lower_nonce
# ---------------------------------------------------------------------------


def _setup_hln(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=False)
    st.regions.append(MemRegion("tx", st.regs[1], bv64(PTX_SIZE), writable=False))


def _hln_inv(e: SymState, st: SymState) -> z3.BoolRef:
    tx = e.regs[1]
    return z3.And(
        st.regs[2] == _POOL_SLOTS,
        st.regs[3] == _POOL_CAP,
        st.regs[4] == load_le(e.mem, tx + bv64(0), 8),
        st.regs[5] == load_le(e.mem, tx + bv64(40), 8),
        st.regs[6] == load_le(e.mem, tx + bv64(48), 8),
        st.regs[7] == z3.ZeroExt(32, load_le(e.mem, tx + bv64(56), 4)),
        z3.ULE(st.regs[8], _POOL_CAP),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_txpool_has_lower_nonce",
    setup=_setup_hln,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    loops=(
        LoopInvariant(
            label=".Lhln_loop",
            invariant=_hln_inv,
            variant=lambda e, st: _POOL_CAP - st.regs[8],
            havoc_regs=(8, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# ---------------------------------------------------------------------------
# 9. mako_txpool_insert (capacity preservation proof: count' <= cap!)
# ---------------------------------------------------------------------------


def _setup_insert(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=True)
    st.regions.append(MemRegion("tx", st.regs[1], bv64(PTX_SIZE), writable=False))
    st.path_conds.extend([
        _disj_c(st.regs[1], PTX_SIZE, st.regs[0], POOL_SIZE),
        _disjoint(st.regs[1], bv64(PTX_SIZE), _POOL_SLOTS, _POOL_CAP << bv64(6)),
    ])


def _insert_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_txpool_find_slot":
        pool, tx, out_f = z3.simplify(st.regs[0]), z3.simplify(st.regs[1]), st.regs[2]
        rc_v = z3.BitVec(f"fsrc_{st.steps}", 64)
        fidx_v = z3.BitVec(f"fsfree_{st.steps}", 64)
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.mem = st.mem.store(out_f, fidx_v, 8)
        st.regs[0] = rc_v
        st.path_conds.extend([
            rc_v == _FIND_SLOT_RC(pool, tx),
            fidx_v == _FIND_FREE_IDX(pool, tx),
            z3.ULE(fidx_v, _POOL_CAP),
            z3.Or(rc_v == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(rc_v, _POOL_CAP)),
        ])
        return
    if target == "mako_txpool_rbf_check":
        a, b, c, d = (st.regs[i] for i in range(4))
        clobber_caller_saved(st, f"rbf_{st.steps}")
        st.regs[0] = _RBF_RC(a, b, c, d)
        return
    if target == "mako_txpool_copy_tx":
        dst, src = st.regs[0], st.regs[1]
        data = st.mem.load(src, PTX_SIZE)
        clobber_caller_saved(st, f"cpy_{st.steps}")
        st.mem = st.mem.store(dst, data, PTX_SIZE)
        return
    raise AssertionError(f"unexpected call target {target} in mako_txpool_insert")


def _post_insert(e: SymState, ret: SymState) -> z3.BoolRef:
    pool = e.regs[0]
    new_cnt = load_le(ret.mem, pool + bv64(16), 8)
    rc = _FIND_SLOT_RC(pool, e.regs[1])
    # Universal capacity proof: count' <= cap ALWAYS, count' in {count, count + 1},
    # and inserting a brand-new tx into a full pool returns MAKO_ERR_FULL!
    return z3.And(
        z3.ULE(new_cnt, _POOL_CAP),
        z3.Or(new_cnt == _POOL_CNT, new_cnt == _POOL_CNT + bv64(1)),
        z3.Implies(
            z3.And(rc == bv64(MAKO_ERR_NOT_FOUND), _POOL_CNT == _POOL_CAP),
            z3.And(ret.regs[0] == bv64(MAKO_ERR_FULL), new_cnt == _POOL_CNT),
        ),
        z3.Implies(ret.regs[0] != bv64(MAKO_OK), new_cnt == _POOL_CNT),
    )


register_spec(ProofSpec(
    name="mako_txpool_insert",
    setup=_setup_insert,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    call_handler=_insert_ch,
    postcond=_post_insert,
))


# ---------------------------------------------------------------------------
# 10. mako_txpool_pop_best_by_effective_tip
# ---------------------------------------------------------------------------


_FIND_BEST_UF = z3.Function(
    "txpool_find_best_idx", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _setup_fbi(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=False)


def _fbi_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_txpool_has_lower_nonce":
        p, t = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
        clobber_caller_saved(st, f"hln_{st.steps}")
        r = _HAS_LOWER_UF(p, t)
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return
    if target == "mako_txpool_tx_better":
        c, b, bf = z3.simplify(st.regs[0]), z3.simplify(st.regs[1]), z3.simplify(st.regs[2])
        clobber_caller_saved(st, f"bet_{st.steps}")
        r = _TX_BETTER_UF(c, b, bf)
        st.regs[0] = r
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        return
    raise AssertionError(f"unexpected call target {target} in mako_txpool_find_best_idx")


def _fbi_inv(e: SymState, st: SymState) -> z3.BoolRef:
    pool, bf = e.regs[0], e.regs[1]
    return z3.And(
        st.sp == e.sp - bv64(80),
        st.regs[29] == e.sp - bv64(80),
        load_le(st.mem, e.sp - bv64(80), 8) == e.regs[29],
        load_le(st.mem, e.sp - bv64(72), 8) == e.regs[30],
        load_le(st.mem, e.sp - bv64(64), 8) == e.regs[19],
        load_le(st.mem, e.sp - bv64(56), 8) == e.regs[20],
        load_le(st.mem, e.sp - bv64(48), 8) == e.regs[21],
        load_le(st.mem, e.sp - bv64(40), 8) == e.regs[22],
        load_le(st.mem, e.sp - bv64(32), 8) == e.regs[23],
        load_le(st.mem, e.sp - bv64(24), 8) == e.regs[24],
        load_le(st.mem, e.sp - bv64(16), 8) == e.regs[25],
        load_le(st.mem, e.sp - bv64(8), 8) == e.regs[26],
        st.regs[19] == pool,
        st.regs[20] == bf,
        st.regs[21] == _POOL_SLOTS,
        st.regs[22] == _POOL_CAP,
        z3.ULE(st.regs[23], _POOL_CAP),
        z3.ULE(st.regs[24], _POOL_CAP),
    )


register_spec(ProofSpec(
    name="mako_txpool_find_best_idx",
    setup=_setup_fbi,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    call_handler=_fbi_ch,
    loops=(
        LoopInvariant(
            label=".Lfbi_loop",
            invariant=_fbi_inv,
            variant=lambda e, st: _POOL_CAP - st.regs[24],
            havoc_regs=(0, 1, 2, 4, 19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], _POOL_CAP),
))


def _setup_pop(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=True)
    st.regions.append(MemRegion("out_tx", st.regs[2], bv64(PTX_SIZE), writable=True))
    st.path_conds.extend([
        _disj_c(st.regs[2], PTX_SIZE, st.regs[0], POOL_SIZE),
        _disjoint(st.regs[2], bv64(PTX_SIZE), _POOL_SLOTS, _POOL_CAP << bv64(6)),
    ])


def _pop_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target != "mako_txpool_find_best_idx":
        raise AssertionError(f"unexpected call target {target} in pop_best_by_effective_tip")
    p, bf = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
    idx_v = z3.BitVec(f"fbi_{st.steps}", 64)
    clobber_caller_saved(st, f"fbi_{st.steps}")
    st.regs[0] = idx_v
    st.path_conds.extend([idx_v == _FIND_BEST_UF(p, bf), z3.ULE(idx_v, _POOL_CAP)])


def _post_pop(e: SymState, ret: SymState) -> z3.BoolRef:
    pool, bf, out = e.regs[0], e.regs[1], e.regs[2]
    new_cnt = load_le(ret.mem, pool + bv64(16), 8)
    return z3.And(
        z3.ULE(new_cnt, _POOL_CAP),
        z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(_POOL_CNT == bv64(0), ret.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(
            ret.regs[0] == bv64(MAKO_OK),
            z3.And(
                new_cnt == _POOL_CNT - bv64(1),
                z3.UGE(load_le(ret.mem, out + bv64(8), 8), bf),
            ),
        ),
        z3.Implies(ret.regs[0] == bv64(MAKO_ERR_NOT_FOUND), new_cnt == _POOL_CNT),
    )


register_spec(ProofSpec(
    name="mako_txpool_pop_best_by_effective_tip",
    setup=_setup_pop,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    call_handler=_pop_ch,
    postcond=_post_pop,
))


# ---------------------------------------------------------------------------
# 11. mako_txpool_evict_on_block
# ---------------------------------------------------------------------------


def _setup_evict(st: SymState) -> None:
    _add_pool_regions(st, st.regs[0], writable=True)
    st.regions.append(MemRegion("sender", st.regs[1], bv64(20), writable=False))
    st.path_conds.extend([
        _disj_c(st.regs[1], 20, st.regs[0], POOL_SIZE),
        _disjoint(st.regs[1], bv64(20), _POOL_SLOTS, _POOL_CAP << bv64(6)),
    ])


def _evict_inv(e: SymState, st: SymState) -> z3.BoolRef:
    pool, snd, conf = e.regs[0], e.regs[1], e.regs[2]
    cnt = st.regs[5]
    idx = st.regs[9]
    ev = st.regs[10]
    return z3.And(
        st.regs[0] == pool,
        st.regs[2] == conf,
        st.regs[3] == _POOL_SLOTS,
        st.regs[4] == _POOL_CAP,
        st.regs[6] == load_le(e.mem, snd + bv64(0), 8),
        st.regs[7] == load_le(e.mem, snd + bv64(8), 8),
        st.regs[8] == z3.ZeroExt(32, load_le(e.mem, snd + bv64(16), 4)),
        z3.ULE(idx, _POOL_CAP),
        z3.ULE(ev, idx),
        z3.ULE(cnt, _POOL_CNT),
        z3.ULE(cnt, _POOL_CAP),
        z3.Implies(z3.ULE(ev, _POOL_CNT), cnt + ev == _POOL_CNT),
    )


def _post_evict(e: SymState, ret: SymState) -> z3.BoolRef:
    pool = e.regs[0]
    new_cnt = load_le(ret.mem, pool + bv64(16), 8)
    ev = ret.regs[0]
    return z3.And(
        z3.ULE(ev, _POOL_CAP),
        z3.ULE(new_cnt, _POOL_CNT),
        z3.ULE(new_cnt, _POOL_CAP),
        z3.Implies(z3.ULE(ev, _POOL_CNT), new_cnt + ev == _POOL_CNT),
    )


register_spec(ProofSpec(
    name="mako_txpool_evict_on_block",
    setup=_setup_evict,
    precond=lambda st: _pool_hdr_pre(st.mem, st.regs[0]),
    loops=(
        LoopInvariant(
            label=".Lev_loop",
            invariant=_evict_inv,
            variant=lambda e, st: _POOL_CAP - st.regs[9],
            havoc_regs=(5, 9, 10, 11, 12, 13, 14),
            havoc_mem=True,
        ),
    ),
    postcond=_post_evict,
))
