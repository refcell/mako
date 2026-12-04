"""Exact Z3 bit-vector operational semantics and symbolic execution for AArch64."""

from __future__ import annotations

import dataclasses
from typing import Callable, Dict, List, Optional, Tuple
import z3

from aarch64_decode import Insn, decode_bitmasks
from obj_loader import FuncImage, Reloc

CALLEE_SAVED = (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30)
CALLER_CLOBBERED = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
SIMD_CALLEE_SAVED = (8, 9, 10, 11, 12, 13, 14, 15)
SIMD_CALLER_CLOBBERED = (0, 1, 2, 3, 4, 5, 6, 7) + tuple(range(16, 32))
BV64 = z3.BitVecSort(64)
BV8 = z3.BitVecSort(8)


def bv64(val: int) -> z3.BitVecRef:
    return z3.BitVecVal(val & 0xFFFFFFFFFFFFFFFF, 64)


def bv32(val: int) -> z3.BitVecRef:
    return z3.BitVecVal(val & 0xFFFFFFFF, 32)


def bv128(val: int) -> z3.BitVecRef:
    return z3.BitVecVal(val & ((1 << 128) - 1), 128)


def _has_array(expr: z3.ExprRef) -> bool:
    seen: set[int] = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_array(cur):
            return True
        if z3.is_quantifier(cur):
            stack.append(cur.body())
        elif z3.is_app(cur):
            stack.extend(cur.children())
    return False


def _raw_load_le(arr: z3.ArrayRef, addr: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
    parts = [z3.Select(arr, addr + bv64(i)) for i in range(nbytes - 1, -1, -1)]
    return parts[0] if nbytes == 1 else z3.Concat(*parts)


def _raw_store_le(
    arr: z3.ArrayRef, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int
) -> z3.ArrayRef:
    for i in range(nbytes):
        arr = z3.Store(arr, addr + bv64(i), z3.Extract(i * 8 + 7, i * 8, val))
    return arr


_RODATA_ARR_CACHE: Dict[bytes, z3.ArrayRef] = {}


def _rodata_z3_array(data: bytes) -> z3.ArrayRef:
    cached = _RODATA_ARR_CACHE.get(data)
    if cached is not None:
        return cached
    arr = z3.K(BV64, z3.BitVecVal(0, 8))
    for i, b in enumerate(data):
        if b != 0:
            arr = z3.Store(arr, bv64(i), z3.BitVecVal(b, 8))
    _RODATA_ARR_CACHE[data] = arr
    return arr

_HiBound = int | z3.BitVecRef
_CONST_BASE_ID = -1
_Span = Tuple[int, int, int]  # (base_expr_id, signed_lo, signed_hi), non-wrapping
_DisjPair = Tuple[int, _HiBound, int, _HiBound]
_CandList = List[Tuple[int, Optional[int], Optional[z3.BitVecRef]]]
_DisjIndex = Tuple[
    Dict[int, int],
    Dict[int, Tuple[int, int]],
    Dict[Tuple[int, int], List[_DisjPair]],
    Dict[Tuple[int, int], List[_DisjPair]],
    Dict[int, z3.BitVecRef],
    set,
    z3.Solver,
    Tuple[z3.BoolRef, ...],
    List[Optional[z3.Solver]],
    Dict[Tuple[int, int, int, int], Tuple[z3.ExprRef, Optional[z3.ExprRef], bool]],
    Dict[int, int],
    Dict[int, int],
    Dict[int, Tuple[z3.BitVecRef, _CandList]],
]
_DisjEntry = Tuple[
    z3.Solver,
    Dict[Tuple[int, int, int, int], Tuple[z3.ExprRef, z3.ExprRef, bool]],
    _DisjIndex,
    Tuple[Tuple[z3.BoolRef, ...], Tuple[z3.BoolRef, ...]],
]
_DISJOINT_SOLVER_CACHE: Dict[Tuple[int, ...], _DisjEntry] = {}
_DISJOINT_BSEL_SOLVER_CACHE: Dict[Tuple[int, ...], z3.Solver] = {}
_BASE_SEL_BV: Dict[Tuple[int, int], Tuple[z3.ExprRef, z3.ExprRef, z3.BitVecRef]] = {}
_BASE_SEL_SEQ = 0
_COND_IDX_CACHE: Dict[int, Tuple[z3.BoolRef, Tuple[z3.BoolRef, ...]]] = {}


def _as_s64(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    return val - (1 << 64) if val >= (1 << 63) else val


def _const_val(expr: z3.ExprRef, const_eqs: Dict[int, int]) -> Optional[int]:
    if z3.is_bv_value(expr):
        return expr.as_long()
    return const_eqs.get(expr.get_id())


def _eval_const64(expr: z3.ExprRef, const_eqs: Dict[int, int]) -> Optional[int]:
    """Evaluate a pure 64-bit constant/const_eq additive expression mod 2^64."""
    cv = _const_val(expr, const_eqs)
    if cv is not None:
        return cv
    if z3.is_app(expr) and expr.num_args() == 2:
        k = expr.decl().kind()
        if k in (z3.Z3_OP_BADD, z3.Z3_OP_BSUB):
            ca = _eval_const64(expr.arg(0), const_eqs)
            cb = _eval_const64(expr.arg(1), const_eqs)
            if ca is not None and cb is not None:
                return ((ca + cb) if k == z3.Z3_OP_BADD else (ca - cb)) & 0xFFFFFFFFFFFFFFFF
    return None


def _const_bv_bounds(expr: z3.ExprRef, limit: int = 256) -> Optional[Tuple[int, int]]:
    """Sound static unsigned [min, max] bounds for a BV expression (None if non-BV/too large)."""
    if not z3.is_bv_sort(expr.sort()):
        return None
    memo: Dict[int, Tuple[int, int]] = {}

    def _rec(n: z3.ExprRef) -> Tuple[int, int]:
        nid = n.get_id()
        hit = memo.get(nid)
        if hit is not None:
            return hit
        w = n.sort().size()
        full = (0, (1 << w) - 1)
        if len(memo) >= limit:
            return full
        if z3.is_bv_value(n):
            v = n.as_long()
            res = (v, v)
        elif z3.is_app(n):
            k = n.decl().kind()
            ch = n.children()
            if k == z3.Z3_OP_ITE and len(ch) == 3:
                b1, b2 = _rec(ch[1]), _rec(ch[2])
                res = (min(b1[0], b2[0]), max(b1[1], b2[1]))
            elif k == z3.Z3_OP_CONCAT and ch:
                mn, mx = 0, 0
                for c in ch:
                    cb = _rec(c)
                    cw = c.sort().size()
                    mn = (mn << cw) | cb[0]
                    mx = (mx << cw) | cb[1]
                res = (mn, mx)
            elif k == z3.Z3_OP_ZERO_EXT and len(ch) == 1:
                res = _rec(ch[0])
            elif k == z3.Z3_OP_EXTRACT and len(ch) == 1:
                hi, lo = n.params()
                cb = _rec(ch[0])
                if lo == 0 and cb[1] < (1 << (hi + 1)):
                    res = cb
                else:
                    res = full
            elif k == z3.Z3_OP_BLSHR and len(ch) == 2 and z3.is_bv_value(ch[1]):
                sh = ch[1].as_long()
                cb = _rec(ch[0])
                res = (0, 0) if sh >= w else (cb[0] >> sh, cb[1] >> sh)
            elif k == z3.Z3_OP_BSHL and len(ch) == 2 and z3.is_bv_value(ch[1]):
                sh = ch[1].as_long()
                cb = _rec(ch[0])
                if sh >= w:
                    res = (0, 0)
                elif (cb[1] << sh) < (1 << w):
                    res = (cb[0] << sh, cb[1] << sh)
                else:
                    res = full
            elif k == z3.Z3_OP_BAND and len(ch) == 2:
                if z3.is_bv_value(ch[1]):
                    res = (0, min(_rec(ch[0])[1], ch[1].as_long()))
                elif z3.is_bv_value(ch[0]):
                    res = (0, min(_rec(ch[1])[1], ch[0].as_long()))
                else:
                    res = full
            elif k == z3.Z3_OP_BADD and ch:
                mn_s, mx_s = 0, 0
                for c in ch:
                    cb = _rec(c)
                    mn_s += cb[0]
                    mx_s += cb[1]
                res = (mn_s, mx_s) if mx_s < (1 << w) else full
            elif k == z3.Z3_OP_BSUB and len(ch) == 2:
                b0, b1 = _rec(ch[0]), _rec(ch[1])
                res = (b0[0] - b1[1], b0[1] - b1[0]) if b0[0] >= b1[1] else full
            else:
                res = full
        else:
            res = full
        memo[nid] = res
        return res

    return _rec(expr)


def _has_bsel(expr: z3.ExprRef) -> bool:
    seen: set[int] = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_const(cur) and cur.decl().name().startswith("__mako_bsel_"):
            return True
        if z3.is_app(cur):
            stack.extend(cur.children())
    return False


def _has_extract(expr: z3.ExprRef) -> bool:
    seen: set[int] = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_app(cur):
            if cur.decl().kind() == z3.Z3_OP_EXTRACT:
                return True
            stack.extend(cur.children())
    return False


def _split_const_plus_sym(
    expr: z3.ExprRef, const_eqs: Dict[int, int]
) -> Optional[Tuple[int, z3.BitVecRef]]:
    if not (z3.is_app(expr) and expr.decl().kind() == z3.Z3_OP_BADD and expr.num_args() == 2):
        return None
    a, b = expr.arg(0), expr.arg(1)
    ca, cb = _eval_const64(a, const_eqs), _eval_const64(b, const_eqs)
    if ca is not None and cb is None:
        return ca, b  # type: ignore[return-value]
    if cb is not None and ca is None:
        return cb, a  # type: ignore[return-value]
    return None


def _split_base_off(expr: z3.ExprRef, const_eqs: Dict[int, int]) -> Optional[Tuple[int, int]]:
    """Decompose `base + const` or `base - const` into (base_id, signed_offset)."""
    if z3.is_bv_value(expr):
        return None
    if z3.is_app(expr):
        k = expr.decl().kind()
        if k == z3.Z3_OP_BADD and expr.num_args() == 2:
            a, b = expr.arg(0), expr.arg(1)
            cb = _const_val(b, const_eqs)
            if cb is not None:
                sub = _split_base_off(a, const_eqs)
                return (sub[0], sub[1] + _as_s64(cb)) if sub is not None else None
            ca = _const_val(a, const_eqs)
            if ca is not None:
                sub = _split_base_off(b, const_eqs)
                return (sub[0], sub[1] + _as_s64(ca)) if sub is not None else None
            return None
        if k == z3.Z3_OP_BSUB and expr.num_args() == 2:
            a, b = expr.arg(0), expr.arg(1)
            cb = _const_val(b, const_eqs)
            if cb is not None:
                sub = _split_base_off(a, const_eqs)
                return (sub[0], sub[1] - _as_s64(cb)) if sub is not None else None
            return None
    return (expr.get_id(), 0)


def _as_ule_pair(cond: z3.ExprRef) -> Optional[Tuple[z3.ExprRef, z3.ExprRef]]:
    if not z3.is_app(cond) or cond.num_args() != 2:
        return None
    k = cond.decl().kind()
    if k == z3.Z3_OP_ULEQ:
        return cond.arg(0), cond.arg(1)
    if k == z3.Z3_OP_UGEQ:
        return cond.arg(1), cond.arg(0)
    return None


def _flatten_and(conds: Tuple[z3.BoolRef, ...]) -> List[z3.BoolRef]:
    flat: List[z3.BoolRef] = []
    stack = list(reversed(conds))
    while stack:
        c = stack.pop()
        if z3.is_and(c):
            stack.extend(reversed(c.children()))
        else:
            flat.append(c)
    return flat


def _collect_add_terms(expr: z3.ExprRef) -> List[z3.ExprRef]:
    terms: List[z3.ExprRef] = []
    stack = [expr]
    while stack:
        cur = stack.pop()
        if z3.is_app(cur) and cur.decl().kind() == z3.Z3_OP_BADD and cur.num_args() >= 2:
            for ch in reversed(cur.children()):
                stack.append(ch)
        else:
            terms.append(cur)
    return terms


def _mentions_any_id(expr: z3.ExprRef, ids: set[int]) -> bool:
    seen: set[int] = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in ids:
            return True
        if cid in seen:
            continue
        seen.add(cid)
        stack.extend(cur.children())
    return False


def _split_base_bound(
    expr: z3.ExprRef, const_eqs: Dict[int, int], base_exprs: Dict[int, z3.BitVecRef]
) -> Optional[Tuple[int, _HiBound]]:
    """Decompose `base + const` or `base + sym_len` into (base_id, int | sym_BitVec)."""
    lin = _split_base_off(expr, const_eqs)
    if lin is not None:
        if lin[0] not in base_exprs:
            for t in _collect_add_terms(expr):
                if t.get_id() == lin[0]:
                    base_exprs[lin[0]] = t
                    break
        return lin[0], lin[1]
    if z3.is_app(expr) and expr.decl().kind() == z3.Z3_OP_BADD and expr.num_args() == 2:
        a, b = expr.arg(0), expr.arg(1)
        aid, bid = a.get_id(), b.get_id()
        if aid in base_exprs and not z3.is_bv_value(b):
            return aid, b
        if bid in base_exprs and not z3.is_bv_value(a):
            return bid, a
    return None


def _resolve_affine(
    bid: int, off: int, affine_eqs: Dict[int, Tuple[int, int]]
) -> Tuple[int, int]:
    seen: set[int] = set()
    while bid in affine_eqs and bid not in seen:
        seen.add(bid)
        nb, delta = affine_eqs[bid]
        bid = nb
        off = _as_s64(off + delta)
    return bid, off


def _abstract_base_selects(expr: z3.ExprRef) -> Optional[z3.ExprRef]:
    """Sound EUF->BV abstraction of Select(base_arr, idx); rejects Store/quantifier/array-UF."""
    global _BASE_SEL_SEQ
    cache: Dict[int, z3.ExprRef] = {}

    def _rec(n: z3.ExprRef) -> Optional[z3.ExprRef]:
        global _BASE_SEL_SEQ
        nid = n.get_id()
        hit = cache.get(nid)
        if hit is not None:
            return hit
        if z3.is_quantifier(n):
            return None
        if z3.is_app(n):
            dk = n.decl().kind()
            if dk == z3.Z3_OP_STORE:
                return None
            if dk == z3.Z3_OP_SELECT:
                arr = n.arg(0)
                if not (z3.is_const(arr) and z3.is_bv_sort(n.sort())):
                    return None
                idx_r = _rec(n.arg(1))
                if idx_r is None:
                    return None
                idx_s = z3.simplify(idx_r)
                skey = (arr.get_id(), idx_s.get_id())
                ent = _BASE_SEL_BV.get(skey)
                if ent is None:
                    if len(_BASE_SEL_BV) >= 8192:
                        _BASE_SEL_BV.clear()
                        _DISJOINT_SOLVER_CACHE.clear()
                        _DISJOINT_BSEL_SOLVER_CACHE.clear()
                        _COND_IDX_CACHE.clear()
                    _BASE_SEL_SEQ += 1
                    bv = z3.BitVec(f"__mako_bsel_{_BASE_SEL_SEQ}", n.sort().size())
                    _BASE_SEL_BV[skey] = (arr, idx_s, bv)
                else:
                    bv = ent[2]
                cache[nid] = bv
                return bv
            ch = n.children()
            if any(z3.is_array(c) for c in ch) or (
                z3.is_bv_sort(n.sort()) and n.sort().size() > 64
            ):
                return None
            nch: List[z3.ExprRef] = []
            changed = False
            for c in ch:
                nc = _rec(c)
                if nc is None:
                    return None
                if nc.get_id() != c.get_id():
                    changed = True
                nch.append(nc)
            if dk == z3.Z3_OP_DISTINCT and len(nch) == 2:
                res = z3.Not(nch[0] == nch[1])
            elif dk == z3.Z3_OP_DISTINCT:
                return None
            elif dk == z3.Z3_OP_CONCAT:
                flat_cc: List[z3.ExprRef] = []
                for c in nch:
                    if z3.is_app(c) and c.decl().kind() == z3.Z3_OP_CONCAT:
                        flat_cc.extend(c.children())
                    else:
                        flat_cc.append(c)
                res = z3.Concat(*flat_cc)
            else:
                res = n.decl()(*nch) if changed else n
            cache[nid] = res
            return res
        if z3.is_array(n):
            return None
        cache[nid] = n
        return n

    return _rec(expr)


def _conds_to_idx(conds: Tuple[z3.BoolRef, ...]) -> Tuple[z3.BoolRef, ...]:
    out: List[z3.BoolRef] = []
    for c in conds:
        cid = c.get_id()
        hit = _COND_IDX_CACHE.get(cid)
        if hit is not None:
            out.extend(hit[1])
            continue
        part: List[z3.BoolRef] = []
        for f in _flatten_and((c,)):
            if not _has_array(f):
                part.append(f)
            else:
                ac = _abstract_base_selects(f)
                if ac is not None:
                    part.append(ac)  # type: ignore[arg-type]
        pt = tuple(part)
        if len(_COND_IDX_CACHE) >= 16384:
            _COND_IDX_CACHE.clear()
        _COND_IDX_CACHE[cid] = (c, pt)
        out.extend(pt)
    return tuple(out)


def _build_disjoint_index(
    bv_conds: Tuple[z3.BoolRef, ...], idx_conds: Tuple[z3.BoolRef, ...]
) -> _DisjIndex:
    """Extract sound certified non-wrapping disjoint interval pairs (const & symbolic lengths)."""
    flat = _flatten_and(idx_conds)
    const_eqs: Dict[int, int] = {}
    affine_eqs: Dict[int, Tuple[int, int]] = {}
    base_exprs: Dict[int, z3.BitVecRef] = {}
    for c in flat:
        if z3.is_eq(c):
            a, b = c.arg(0), c.arg(1)
            if z3.is_bv_value(b) and not z3.is_bv_value(a):
                const_eqs[a.get_id()] = b.as_long()
            elif z3.is_bv_value(a) and not z3.is_bv_value(b):
                const_eqs[b.get_id()] = a.as_long()
    for c in flat:
        if z3.is_eq(c):
            a, b = c.arg(0), c.arg(1)
            if not (z3.is_bv_sort(a.sort()) and a.sort().size() == 64):
                continue
            if z3.is_const(a) and not z3.is_bv_value(a) and a.get_id() not in const_eqs:
                sp = _split_base_off(b, const_eqs)
                if sp is not None and sp[0] != a.get_id():
                    affine_eqs.setdefault(a.get_id(), sp)
                    if sp[0] not in base_exprs:
                        for t in _collect_add_terms(b):
                            if t.get_id() == sp[0]:
                                base_exprs[sp[0]] = t
                                break
                    continue
            if z3.is_const(b) and not z3.is_bv_value(b) and b.get_id() not in const_eqs:
                sp = _split_base_off(a, const_eqs)
                if sp is not None and sp[0] != b.get_id():
                    affine_eqs.setdefault(b.get_id(), sp)
                    if sp[0] not in base_exprs:
                        for t in _collect_add_terms(a):
                            if t.get_id() == sp[0]:
                                base_exprs[sp[0]] = t
                                break
    nonwrap: set[_Span] = set()
    nonwrap_sym: set[Tuple[int, int]] = set()  # (base_id, sym_len_id) for [base, base+sym_len)
    const_nonwrap_sym: set[Tuple[int, int]] = set()  # (const_lo, sym_len_id) for [C, C+sym_len)
    low_bound: Dict[int, int] = {}
    high_bound: Dict[int, int] = {}
    # Pass 1: collect non-wrapping constant and symbolic spans + scalar bounds.
    for c in flat:
        ule = _as_ule_pair(c)
        if ule is None:
            continue
        lhs, rhs = ule
        cl, cr = _const_val(lhs, const_eqs), _const_val(rhs, const_eqs)
        if cl is not None and cr is None:
            bid = rhs.get_id()
            low_bound[bid] = max(low_bound.get(bid, 0), cl)
            base_exprs.setdefault(bid, rhs)
            cs = _split_const_plus_sym(rhs, const_eqs)
            if cs is not None and cs[0] == cl:
                const_nonwrap_sym.add((cl, cs[1].get_id()))
        elif cr is not None and cl is None:
            bid = lhs.get_id()
            high_bound[bid] = min(high_bound.get(bid, (1 << 64) - 1), cr)
            base_exprs.setdefault(bid, lhs)
        else:
            s1 = _split_base_off(lhs, const_eqs)
            if s1 is not None and s1[0] not in base_exprs:
                for t in _collect_add_terms(lhs):
                    if t.get_id() == s1[0]:
                        base_exprs[s1[0]] = t
                        break
            s2 = _split_base_bound(rhs, const_eqs, base_exprs)
            if s1 is not None and s2 is not None and s1[0] == s2[0]:
                if isinstance(s2[1], int):
                    if s1[1] <= s2[1]:
                        nonwrap.add((s1[0], s1[1], s2[1]))
                elif s1[1] == 0:
                    nonwrap_sym.add((s1[0], s2[1].get_id()))
    # Propagate upper bounds from `base + sym_len <= C` (with non-wrapping `base <= base+sym_len`).
    for bid, ub in list(high_bound.items()):
        bexpr = base_exprs.get(bid)
        if bexpr is None:
            continue
        sb = _split_base_bound(bexpr, const_eqs, base_exprs)
        if sb is not None:
            if not isinstance(sb[1], int) and (sb[0], sb[1].get_id()) in nonwrap_sym:
                high_bound[sb[0]] = min(high_bound.get(sb[0], (1 << 64) - 1), ub)
            elif isinstance(sb[1], int) and sb[1] >= 0 and ub >= sb[1]:
                if (sb[0], 0, sb[1]) in nonwrap:
                    high_bound[sb[0]] = min(high_bound.get(sb[0], (1 << 64) - 1), ub - sb[1])
    def _is_nonwrap(bid: int, lo: int, hi: _HiBound) -> bool:
        if bid == _CONST_BASE_ID:
            if isinstance(hi, int):
                return 0 <= lo <= hi < (1 << 64)
            return (lo, hi.get_id()) in const_nonwrap_sym
        if not isinstance(hi, int):
            return lo == 0 and (bid, hi.get_id()) in nonwrap_sym
        if lo > hi:
            return False
        if (bid, lo, hi) in nonwrap:
            return True
        lb = low_bound.get(bid)
        ub = high_bound.get(bid)
        if lo < 0 and hi <= 0 and lb is not None and lb >= -lo:
            return True
        if lo >= 0 and ub is not None and ub + hi < (1 << 64):
            return True
        return False
    pairs: Dict[Tuple[int, int], List[_DisjPair]] = {}
    same_or_disj: Dict[Tuple[int, int], List[_DisjPair]] = {}

    def _add_pair(
        dst: Dict[Tuple[int, int], List[_DisjPair]],
        b1: int,
        lo1: int,
        hi1: _HiBound,
        b2: int,
        lo2: int,
        hi2: _HiBound,
    ) -> None:
        if _is_nonwrap(b1, lo1, hi1) and _is_nonwrap(b2, lo2, hi2):
            dst.setdefault((b1, b2), []).append((lo1, hi1, lo2, hi2))
            dst.setdefault((b2, b1), []).append((lo2, hi2, lo1, hi1))

    def _pair_hi(
        e: z3.ExprRef, const_lo: Optional[int] = None
    ) -> Optional[Tuple[int, _HiBound]]:
        cv = _eval_const64(e, const_eqs)
        if cv is not None:
            return _CONST_BASE_ID, cv
        if const_lo is not None:
            cs = _split_const_plus_sym(e, const_eqs)
            if cs is not None and cs[0] == const_lo:
                return _CONST_BASE_ID, cs[1]
        return _split_base_bound(e, const_eqs, base_exprs)

    def _pair_lo(e: z3.ExprRef) -> Optional[Tuple[int, int]]:
        cv = _eval_const64(e, const_eqs)
        if cv is not None:
            return _CONST_BASE_ID, cv
        return _split_base_off(e, const_eqs)

    def _parse_ule_disj(
        e1: z3.ExprRef, e2: z3.ExprRef
    ) -> Optional[Tuple[int, int, _HiBound, int, int, _HiBound]]:
        u1, u2 = _as_ule_pair(e1), _as_ule_pair(e2)
        if u1 is None or u2 is None:
            return None
        b_lo, a_lo = _pair_lo(u1[1]), _pair_lo(u2[1])
        if b_lo is None or a_lo is None:
            return None
        a_hi = _pair_hi(u1[0], a_lo[1] if a_lo[0] == _CONST_BASE_ID else None)
        b_hi = _pair_hi(u2[0], b_lo[1] if b_lo[0] == _CONST_BASE_ID else None)
        if a_hi is None or b_hi is None:
            return None
        if a_hi[0] == a_lo[0] and b_hi[0] == b_lo[0] and a_hi[0] != b_hi[0]:
            return a_hi[0], a_lo[1], a_hi[1], b_hi[0], b_lo[1], b_hi[1]
        return None

    for c in flat:
        if not z3.is_or(c):
            continue
        na = c.num_args()
        if na == 2:
            parsed = _parse_ule_disj(c.arg(0), c.arg(1))
            if parsed is not None:
                _add_pair(pairs, *parsed)
        elif na == 3:
            args = [c.arg(0), c.arg(1), c.arg(2)]
            for eq_i in range(3):
                eq_a = args[eq_i]
                if not z3.is_eq(eq_a):
                    continue
                lhs_e, rhs_e = eq_a.arg(0), eq_a.arg(1)
                if (
                    not z3.is_bv_sort(lhs_e.sort())
                    or lhs_e.sort().size() != 64
                    or z3.is_bv_value(lhs_e)
                    or z3.is_bv_value(rhs_e)
                ):
                    continue
                o1, o2 = args[(eq_i + 1) % 3], args[(eq_i + 2) % 3]
                parsed = _parse_ule_disj(o1, o2)
                if parsed is not None and {parsed[0], parsed[3]} == {
                    lhs_e.get_id(),
                    rhs_e.get_id(),
                }:
                    _add_pair(same_or_disj, *parsed)
                    break
    for b_lo_id, ub in high_bound.items():
        if ub < 0x08000000 and low_bound.get(b_lo_id, 0) >= 0x10000:
            ro_len = 0x08000000 - ub
            for sp_id, lb in low_bound.items():
                if sp_id != b_lo_id and lb >= 0x10000000:
                    _add_pair(pairs, b_lo_id, 0, ro_len, sp_id, -0x08000000, 0)
    # Pure index-bound solver excluding Or-clauses, bsel terms, and pointer base variables!
    ptr_ids = {b for (b, _) in pairs.keys()} | {b for (b, _) in same_or_disj.keys()}
    s_idx = z3.SolverFor("QF_BV")
    s_idx.set("timeout", 250)
    ext_conds: List[z3.BoolRef] = []
    seen_idx: set[int] = set()
    for c in flat:
        cid = c.get_id()
        if cid in seen_idx:
            continue
        seen_idx.add(cid)
        if _mentions_any_id(c, ptr_ids):
            if _has_extract(c):
                cs = z3.simplify(c)
                if not _mentions_any_id(cs, ptr_ids):
                    c = cs
                else:
                    continue
            else:
                continue
        if not z3.is_or(c) and not _has_bsel(c):
            s_idx.add(c)
        else:
            ext_conds.append(c)
    return (
        const_eqs,
        affine_eqs,
        pairs,
        same_or_disj,
        base_exprs,
        ptr_ids,
        s_idx,
        tuple(ext_conds),
        [None],
        {},
        low_bound,
        high_bound,
        {},
    )


def _find_base_candidates(
    expr: z3.BitVecRef,
    const_eqs: Dict[int, int],
    affine_eqs: Dict[int, Tuple[int, int]],
    base_exprs: Dict[int, z3.BitVecRef],
    ptr_ids: set,
) -> List[Tuple[int, Optional[int], Optional[z3.BitVecRef]]]:
    """Return candidate (base_id, const_off, sym_off) decompositions whose base is in ptr_ids."""
    cands: List[Tuple[int, Optional[int], Optional[z3.BitVecRef]]] = []
    seen_b: set[int] = set()
    if _CONST_BASE_ID in ptr_ids:
        cv = _eval_const64(expr, const_eqs)
        if cv is not None:
            cands.append((_CONST_BASE_ID, cv, None))
            seen_b.add(_CONST_BASE_ID)
    lin = _split_base_off(expr, const_eqs)
    if lin is not None:
        rid, roff = _resolve_affine(lin[0], lin[1], affine_eqs)
        if rid in ptr_ids and rid not in seen_b:
            cands.append((rid, roff, None))
            seen_b.add(rid)
        if lin[0] in ptr_ids and lin[0] not in seen_b:
            cands.append((lin[0], lin[1], None))
            seen_b.add(lin[0])
    terms = _collect_add_terms(expr)
    for term in terms:
        tid = term.get_id()
        if tid in ptr_ids and tid in base_exprs and tid not in seen_b:
            off = z3.simplify(expr - base_exprs[tid])
            seen_b.add(tid)
            if z3.is_bv_value(off):
                cands.append((tid, _as_s64(off.as_long()), None))
            else:
                cands.append((tid, None, off))
        elif tid in affine_eqs:
            rid, delta = _resolve_affine(tid, 0, affine_eqs)
            if rid in ptr_ids and rid not in seen_b:
                off = z3.simplify(expr - term + bv64(delta))
                seen_b.add(rid)
                if z3.is_bv_value(off):
                    cands.append((rid, _as_s64(off.as_long()), None))
                else:
                    cands.append((rid, None, off))
    if _CONST_BASE_ID in ptr_ids and _CONST_BASE_ID not in seen_b:
        c_sum = 0
        rem: List[z3.BitVecRef] = []
        had_const = False
        for term in terms:
            cv = _eval_const64(term, const_eqs)
            if cv is not None:
                c_sum = (c_sum + cv) & 0xFFFFFFFFFFFFFFFF
                had_const = True
            else:
                rem.append(term)  # type: ignore[arg-type]
        if had_const and rem:
            sym_a: z3.BitVecRef = bv64(c_sum)
            for rt in rem:
                sym_a = sym_a + rt
            cands.append((_CONST_BASE_ID, None, z3.simplify(sym_a)))
    return cands


def _check_idx_unsat(
    s_idx: z3.Solver,
    ext_conds: Tuple[z3.BoolRef, ...],
    ext_box: List[Optional[z3.Solver]],
    cond: z3.BoolRef,
) -> bool:
    s_idx.push()
    s_idx.add(cond)
    ok = s_idx.check() == z3.unsat
    s_idx.pop()
    if ok or not ext_conds:
        return ok
    s_ext = ext_box[0]
    if s_ext is None:
        s_ext = z3.SolverFor("QF_BV")
        s_ext.set("timeout", 150)
        for a in s_idx.assertions():
            s_ext.add(a)
        for a in ext_conds:
            s_ext.add(a)
        ext_box[0] = s_ext
    s_ext.push()
    s_ext.add(cond)
    ok = s_ext.check() == z3.unsat
    s_ext.pop()
    return ok


def _in_span_offset(
    off_c: Optional[int],
    off_sym: Optional[z3.BitVecRef],
    length: int,
    lo: int,
    hi: _HiBound,
    s_idx: z3.Solver,
    ext_conds: Tuple[z3.BoolRef, ...],
    ext_box: List[Optional[z3.Solver]],
    span_memo: Dict[Tuple[int, int, int, int], Tuple[z3.ExprRef, Optional[z3.ExprRef], bool]],
) -> bool:
    if isinstance(hi, int):
        if off_c is not None:
            return lo <= off_c and off_c + length <= hi
        if off_sym is None or hi - lo < length or hi - lo >= (1 << 64):
            return False
        key = (off_sym.get_id(), length, lo, hi)
        cached = span_memo.get(key)
        if cached is not None:
            return cached[2]
        shifted = z3.simplify(off_sym - bv64(lo)) if lo != 0 else off_sym
        bnds = _const_bv_bounds(shifted)
        if bnds is not None and bnds[1] <= (hi - lo) - length:
            ok = True
        else:
            ok = _check_idx_unsat(
                s_idx, ext_conds, ext_box, z3.UGT(shifted, bv64((hi - lo) - length))
            )
        if len(span_memo) >= 4096:
            span_memo.clear()
        span_memo[key] = (off_sym, None, ok)
        return ok
    # Symbolic upper bound `hi: BitVecRef` with lo >= 0 (lo == 0 for ptr base, lo >= 0 for const).
    if lo < 0:
        return False
    off_bv = bv64(off_c) if off_c is not None else off_sym
    if off_bv is None or (lo == 0 and off_c is not None and off_c < 0):
        return False
    key = (off_bv.get_id(), length, -1 - lo, hi.get_id())
    cached = span_memo.get(key)
    if cached is not None:
        return cached[2]
    shifted = z3.simplify(off_bv - bv64(lo)) if lo != 0 else off_bv
    ok = _check_idx_unsat(
        s_idx,
        ext_conds,
        ext_box,
        z3.Or(z3.ULT(hi, bv64(length)), z3.UGT(shifted, hi - bv64(length))),
    )
    if len(span_memo) >= 4096:
        span_memo.clear()
    span_memo[key] = (off_bv, hi, ok)
    return ok


def _sym_stack_gap_disj(
    r_sym: Tuple[int, Optional[int], Optional[z3.BitVecRef]],
    l_sym: int,
    lo_s: int,
    hi_s: _HiBound,
    r_stk: Tuple[int, Optional[int], Optional[z3.BitVecRef]],
    l_stk: int,
    lo_k: int,
    hi_k: _HiBound,
    low_bound: Dict[int, int],
    high_bound: Dict[int, int],
) -> bool:
    """Prove [b_sym+o1, +l1) disjoint from [b_stk+o2, +l2) using stack guard gap even if len=0."""
    if lo_s != 0 or isinstance(hi_s, int) or not isinstance(hi_k, int) or lo_k >= 0 or hi_k > 0:
        return False
    o_sym, o_stk = r_sym[1], r_stk[1]
    if o_sym is None or o_stk is None or o_sym < 0:
        return False
    if o_stk < lo_k or o_stk + l_stk > hi_k or o_sym + l_sym > o_stk - lo_k:
        return False
    if low_bound.get(r_stk[0], 0) < -lo_k:
        return False
    ub = high_bound.get(r_sym[0])
    return ub is not None and ub + o_sym + l_sym < (1 << 64)


def _fast_interval_disjoint(
    a1: z3.BitVecRef, l1: int, a2: z3.BitVecRef, l2: int, idx: _DisjIndex
) -> bool:
    (
        const_eqs,
        affine_eqs,
        pairs,
        same_or_disj,
        base_exprs,
        ptr_ids,
        s_idx,
        ext_conds,
        ext_box,
        span_memo,
        low_bound,
        high_bound,
        cand_cache,
    ) = idx
    lin1 = _split_base_off(a1, const_eqs)
    lin2 = _split_base_off(a2, const_eqs)
    if lin1 is not None and lin2 is not None:
        r1_id, r1_off = _resolve_affine(lin1[0], lin1[1], affine_eqs)
        r2_id, r2_off = _resolve_affine(lin2[0], lin2[1], affine_eqs)
        if r1_id == r2_id:
            d = (r1_off - r2_off) & ((1 << 64) - 1)
            if l2 <= d <= ((1 << 64) - l1):
                return True
    if not pairs and not same_or_disj:
        return False
    a1_id, a2_id = a1.get_id(), a2.get_id()
    hit1 = cand_cache.get(a1_id)
    if hit1 is not None:
        c1 = hit1[1]
    else:
        c1 = _find_base_candidates(a1, const_eqs, affine_eqs, base_exprs, ptr_ids)
        if len(cand_cache) >= 4096:
            cand_cache.clear()
        cand_cache[a1_id] = (a1, c1)
    if not c1:
        return False
    hit2 = cand_cache.get(a2_id)
    if hit2 is not None:
        c2 = hit2[1]
    else:
        c2 = _find_base_candidates(a2, const_eqs, affine_eqs, base_exprs, ptr_ids)
        if len(cand_cache) >= 4096:
            cand_cache.clear()
        cand_cache[a2_id] = (a2, c2)
    if not c2:
        return False
    for r1 in c1:
        for r2 in c2:
            if r1[0] == _CONST_BASE_ID and r2[0] == _CONST_BASE_ID:
                e1 = bv64(r1[1]) if r1[1] is not None else r1[2]
                e2 = bv64(r2[1]) if r2[1] is not None else r2[2]
                if e1 is not None and e2 is not None:
                    d_expr = z3.simplify(e1 - e2)
                    ckey = (d_expr.get_id(), l1, l2, -3)
                    hit = span_memo.get(ckey)
                    if hit is not None:
                        if hit[2]:
                            return True
                    else:
                        ok_c = _check_idx_unsat(
                            s_idx,
                            (),
                            [None],
                            z3.Or(z3.ULT(d_expr, bv64(l2)), z3.UGT(d_expr, bv64((1 << 64) - l1))),
                        )
                        if len(span_memo) >= 4096:
                            span_memo.clear()
                        span_memo[ckey] = (d_expr, None, ok_c)
                        if ok_c:
                            return True
            cands = pairs.get((r1[0], r2[0]))
            if cands:
                for lo1, hi1, lo2, hi2 in cands:
                    if _in_span_offset(
                        r1[1], r1[2], l1, lo1, hi1, s_idx, ext_conds, ext_box, span_memo
                    ) and _in_span_offset(
                        r2[1], r2[2], l2, lo2, hi2, s_idx, ext_conds, ext_box, span_memo
                    ):
                        return True
                    if _sym_stack_gap_disj(
                        r1, l1, lo1, hi1, r2, l2, lo2, hi2, low_bound, high_bound
                    ) or _sym_stack_gap_disj(
                        r2, l2, lo2, hi2, r1, l1, lo1, hi1, low_bound, high_bound
                    ):
                        return True
            if r1[1] is not None and r2[1] is not None:
                scands = same_or_disj.get((r1[0], r2[0]))
                if scands:
                    d = (r1[1] - r2[1]) & ((1 << 64) - 1)
                    if l2 <= d <= ((1 << 64) - l1):
                        for lo1, hi1, lo2, hi2 in scands:
                            if _in_span_offset(
                                r1[1], None, l1, lo1, hi1, s_idx, ext_conds, ext_box, span_memo
                            ) and _in_span_offset(
                                r2[1], None, l2, lo2, hi2, s_idx, ext_conds, ext_box, span_memo
                            ):
                                return True
    return False


def _ranges_disjoint(
    a1: z3.BitVecRef,
    l1: int,
    a2: z3.BitVecRef,
    l2: int,
    bv_conds: Tuple[z3.BoolRef, ...],
    idx_conds: Optional[Tuple[z3.BoolRef, ...]] = None,
) -> bool:
    """Sound mod-2^64 interval disjointness test via fast constant check or QF_BV."""
    diff = z3.simplify(a1 - a2)
    if z3.is_bv_value(diff):
        d = diff.as_long()
        return l2 <= d <= ((1 << 64) - l1)
    db = _const_bv_bounds(diff)
    if db is not None and l2 <= db[0] and db[1] <= ((1 << 64) - l1):
        return True
    ic = idx_conds if idx_conds is not None else bv_conds
    if not bv_conds and not ic:
        return False
    bvc_key = tuple(c.get_id() for c in bv_conds) + (-1,) + tuple(c.get_id() for c in ic)
    entry = _DISJOINT_SOLVER_CACHE.get(bvc_key)
    if entry is None:
        if len(_DISJOINT_SOLVER_CACHE) >= 32:
            _DISJOINT_SOLVER_CACHE.clear()
            _DISJOINT_BSEL_SOLVER_CACHE.clear()
        s = z3.SolverFor("QF_BV")
        s.add(*bv_conds)
        entry = (s, {}, _build_disjoint_index(bv_conds, ic), (bv_conds, ic))
        _DISJOINT_SOLVER_CACHE[bvc_key] = entry
    s, res_memo, disj_idx, _ = entry
    q_key = (a1.get_id(), l1, a2.get_id(), l2)
    cached = res_memo.get(q_key)
    if cached is not None:
        return cached[2]
    qa1 = _abstract_base_selects(a1) if _has_array(a1) else a1
    qa2 = _abstract_base_selects(a2) if _has_array(a2) else a2
    if qa1 is None or qa2 is None:
        if len(res_memo) >= 4096:
            res_memo.clear()
        res_memo[q_key] = (a1, a2, False)
        return False
    qa1_bv: z3.BitVecRef = qa1  # type: ignore[assignment]
    qa2_bv: z3.BitVecRef = qa2  # type: ignore[assignment]
    if _fast_interval_disjoint(qa1_bv, l1, qa2_bv, l2, disj_idx):
        if len(res_memo) >= 4096:
            res_memo.clear()
        res_memo[q_key] = (a1, a2, True)
        return True
    used_bsel = qa1_bv.get_id() != a1.get_id() or qa2_bv.get_id() != a2.get_id()
    q_diff = z3.simplify(qa1_bv - qa2_bv) if used_bsel else diff
    overlap = z3.Or(z3.ULT(q_diff, bv64(l2)), z3.ULT(-q_diff, bv64(l1)))
    s_idx = disj_idx[6]
    s_idx.push()
    s_idx.add(overlap)
    disj = s_idx.check() == z3.unsat
    s_idx.pop()
    if not disj and not used_bsel:
        s.push()
        s.add(overlap)
        disj = s.check() == z3.unsat
        s.pop()
    elif not disj and used_bsel:
        sb = _DISJOINT_BSEL_SOLVER_CACHE.get(bvc_key)
        if sb is None:
            sb = z3.SolverFor("QF_BV")
            sb.set("timeout", 100)
            sb.add(*ic)
            _DISJOINT_BSEL_SOLVER_CACHE[bvc_key] = sb
        sb.push()
        sb.add(overlap)
        disj = sb.check() == z3.unsat
        sb.pop()
    if len(res_memo) >= 4096:
        res_memo.clear()
    res_memo[q_key] = (a1, a2, disj)
    return disj


@dataclasses.dataclass(frozen=True)
class SymMem:
    """Byte-addressed symbolic memory with sound QF_BV read-over-write reduction."""

    base: z3.ArrayRef
    writes: Tuple[Tuple[z3.BitVecRef, z3.BitVecRef, int], ...] = ()
    bv_conds: Tuple[z3.BoolRef, ...] = ()
    rodata: Tuple[Tuple[z3.BitVecRef, bytes], ...] = ()
    idx_conds: Tuple[z3.BoolRef, ...] = ()

    def with_conds(self, conds: List[z3.BoolRef]) -> "SymMem":
        bvc = tuple(c for c in conds if not _has_array(c))
        return SymMem(self.base, self.writes, bvc, self.rodata, _conds_to_idx(tuple(conds)))

    def store(self, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> "SymMem":
        return SymMem(
            self.base,
            self.writes + ((z3.simplify(addr), val, nbytes),),
            self.bv_conds,
            self.rodata,
            self.idx_conds,
        )

    def load(
        self,
        addr: z3.BitVecRef,
        nbytes: int,
        extra_conds: Optional[List[z3.BoolRef]] = None,
    ) -> z3.BitVecRef:
        addr_s = z3.simplify(addr)
        bvc = self.bv_conds
        ic = self.idx_conds or bvc
        if extra_conds:
            bvc = bvc + tuple(c for c in extra_conds if not _has_array(c))
            ic = ic + _conds_to_idx(tuple(extra_conds))
        maybe_ro: List[Tuple[z3.BitVecRef, bytes]] = []
        for ro_base, ro_bytes in self.rodata:
            diff = z3.simplify(addr_s - ro_base)
            if z3.is_bv_value(diff):
                d = diff.as_long()
                if d + nbytes <= len(ro_bytes):
                    val = int.from_bytes(ro_bytes[d : d + nbytes], "little")
                    return z3.BitVecVal(val, nbytes * 8)
                continue
            if _ranges_disjoint(addr_s, nbytes, ro_base, len(ro_bytes), bvc, ic):
                continue
            qa = _abstract_base_selects(addr_s) if _has_array(addr_s) else addr_s
            if qa is not None:
                s_in = z3.SolverFor("QF_BV")
                s_in.add(*bvc)
                qa_bv: z3.BitVecRef = qa  # type: ignore[assignment]
                s_in.add(z3.Not(_in_region(qa_bv, nbytes, ro_base, bv64(len(ro_bytes)))))
                if s_in.check() == z3.unsat:
                    ro_arr = _rodata_z3_array(ro_bytes)
                    return _raw_load_le(ro_arr, z3.simplify(addr_s - ro_base), nbytes)
            maybe_ro.append((ro_base, ro_bytes))
        res: Optional[z3.BitVecRef] = None
        for idx in range(len(self.writes) - 1, -1, -1):
            w_addr, w_val, w_len = self.writes[idx]
            diff = z3.simplify(addr_s - w_addr)
            if z3.is_bv_value(diff):
                d = diff.as_long()
                if d + nbytes <= w_len:
                    res = z3.Extract((d + nbytes) * 8 - 1, d * 8, w_val)
                    break
                if w_len <= d <= ((1 << 64) - nbytes):
                    continue
            elif _ranges_disjoint(addr_s, nbytes, w_addr, w_len, bvc, ic):
                continue
            # Potential overlap: materialize sound Z3 array up through write idx.
            arr = self.base
            for j in range(idx + 1):
                wa, wv, wl = self.writes[j]
                if not _ranges_disjoint(addr_s, nbytes, wa, wl, bvc, ic):
                    arr = _raw_store_le(arr, wa, wv, wl)
            res = _raw_load_le(arr, addr_s, nbytes)
            break
        if res is None:
            res = _raw_load_le(self.base, addr_s, nbytes)
        for ro_base, ro_bytes in maybe_ro:
            ro_arr = _rodata_z3_array(ro_bytes)
            ro_val = _raw_load_le(ro_arr, z3.simplify(addr_s - ro_base), nbytes)
            res = z3.If(_in_region(addr_s, nbytes, ro_base, bv64(len(ro_bytes))), ro_val, res)
        return res

    def to_z3_array(self) -> z3.ArrayRef:
        arr = self.base
        for wa, wv, wl in self.writes:
            arr = _raw_store_le(arr, wa, wv, wl)
        return arr

    def eq_mem(self, other: "SymMem") -> z3.BoolRef:
        if self.base.eq(other.base) and len(self.writes) == len(other.writes):
            if all(
                a1.eq(a2) and v1.eq(v2) and l1 == l2
                for (a1, v1, l1), (a2, v2, l2) in zip(self.writes, other.writes)
            ):
                return z3.BoolVal(True)
        return self.to_z3_array() == other.to_z3_array()


def load_le(mem: SymMem | z3.ArrayRef, addr: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
    """Load little-endian nbytes from SymMem or raw Z3 byte array."""
    if isinstance(mem, SymMem):
        return mem.load(addr, nbytes)
    return _raw_load_le(mem, addr, nbytes)


def store_le(
    mem: SymMem | z3.ArrayRef, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int
) -> SymMem | z3.ArrayRef:
    """Store little-endian nbytes into SymMem or raw Z3 byte array."""
    if isinstance(mem, SymMem):
        return mem.store(addr, val, nbytes)
    return _raw_store_le(mem, addr, val, nbytes)


@dataclasses.dataclass(frozen=True)
class MemRegion:
    name: str
    base: z3.BitVecRef
    length: z3.BitVecRef
    writable: bool = False


@dataclasses.dataclass
class SymState:
    regs: Dict[int, z3.BitVecRef]
    sp: z3.BitVecRef
    n: z3.BoolRef
    z: z3.BoolRef
    c: z3.BoolRef
    v: z3.BoolRef
    mem: SymMem
    pc: int
    path_conds: List[z3.BoolRef]
    regions: List[MemRegion]
    stack_top: z3.BitVecRef
    stack_limit: int
    steps: int = 0
    sym_addrs: Dict[str, z3.BitVecRef] = dataclasses.field(default_factory=dict)
    rodata_bases: Dict[str, Tuple[z3.BitVecRef, int]] = dataclasses.field(default_factory=dict)
    vregs: Dict[int, z3.BitVecRef] = dataclasses.field(default_factory=dict)
    obj_format: str = "macho"

    def sync_mem_conds(self) -> None:
        self.mem = self.mem.with_conds(self.path_conds)

    def clone(self) -> "SymState":
        return SymState(
            regs=dict(self.regs),
            sp=self.sp,
            n=self.n,
            z=self.z,
            c=self.c,
            v=self.v,
            mem=self.mem,
            pc=self.pc,
            path_conds=list(self.path_conds),
            regions=list(self.regions),
            stack_top=self.stack_top,
            stack_limit=self.stack_limit,
            steps=self.steps,
            sym_addrs=dict(self.sym_addrs),
            rodata_bases=dict(self.rodata_bases),
            vregs=dict(self.vregs),
            obj_format=self.obj_format,
        )

    def read_reg(self, r: int, sf: int = 1, sp_ok: bool = False) -> z3.BitVecRef:
        if r == 31:
            val = self.sp if sp_ok else bv64(0)
        else:
            val = self.regs[r]
        return val if sf else z3.Extract(31, 0, val)

    def write_reg(
        self, r: int, val: z3.BitVecRef, sf: int = 1, sp_ok: bool = False
    ) -> None:
        val64 = val if sf else z3.ZeroExt(32, val)
        if r == 31:
            if sp_ok:
                self.sp = val64
        else:
            self.regs[r] = val64

    def read_vreg(self, r: int, nbits: int = 128) -> z3.BitVecRef:
        val = self.vregs[r]
        return val if nbits == 128 else z3.Extract(nbits - 1, 0, val)

    def write_vreg(self, r: int, val: z3.BitVecRef) -> None:
        sz = val.size()
        self.vregs[r] = val if sz == 128 else z3.ZeroExt(128 - sz, val)


def _in_region(
    addr: z3.BitVecRef, size: int, base: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    sz = bv64(size)
    return z3.And(
        z3.UGE(addr, base),
        z3.ULE(sz, length),
        z3.ULE(addr - base, length - sz),
    )


def check_mem_access(
    state: SymState,
    addr: z3.BitVecRef,
    size: int,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    """Emit a formal memory-bounds proof obligation for every load/store."""
    stack_base = state.stack_top - bv64(state.stack_limit)
    allowed = [_in_region(addr, size, stack_base, bv64(state.stack_limit))]
    for reg in state.regions:
        if (not writable) or reg.writable:
            allowed.append(_in_region(addr, size, reg.base, reg.length))
    cond = z3.Or(*allowed)
    pcond = z3.And(*state.path_conds) if state.path_conds else z3.BoolVal(True)
    obligations.append((f"mem_{'write' if writable else 'read'}_{tag}", z3.Implies(pcond, cond)))


def eval_cond(st: SymState, cond: int) -> z3.BoolRef:
    base = cond >> 1
    invert = bool(cond & 1)
    if base == 0:
        res = st.z
    elif base == 1:
        res = st.c
    elif base == 2:
        res = st.n
    elif base == 3:
        res = st.v
    elif base == 4:
        res = z3.And(st.c, z3.Not(st.z))
    elif base == 5:
        res = st.n == st.v
    elif base == 6:
        res = z3.And(st.n == st.v, z3.Not(st.z))
    else:
        return z3.BoolVal(True)
    return z3.Not(res) if invert else res


def _apply_shift(val: z3.BitVecRef, stype: int, amt: int, width: int) -> z3.BitVecRef:
    if amt == 0:
        return val
    sh = z3.BitVecVal(amt, width)
    if stype == 0:
        return val << sh
    if stype == 1:
        return z3.LShR(val, sh)
    if stype == 2:
        return val >> sh
    return z3.RotateRight(val, amt)


def _add_with_carry(
    a: z3.BitVecRef, b: z3.BitVecRef, carry_in: z3.BoolRef, width: int
) -> Tuple[z3.BitVecRef, z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    """Exact ARMv8 AddWithCarry(a, b, carry_in) returning (res, N, Z, C, V)."""
    c_ext = z3.If(carry_in, z3.BitVecVal(1, width + 1), z3.BitVecVal(0, width + 1))
    u_sum = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + c_ext
    s_sum = z3.SignExt(1, a) + z3.SignExt(1, b) + c_ext
    res = z3.Extract(width - 1, 0, u_sum)
    n_flag = z3.Extract(width - 1, width - 1, res) == z3.BitVecVal(1, 1)
    z_flag = res == z3.BitVecVal(0, width)
    c_flag = z3.Extract(width, width, u_sum) == z3.BitVecVal(1, 1)
    v_flag = s_sum != z3.SignExt(1, res)
    return res, n_flag, z_flag, c_flag, v_flag


def _add_flags(
    a: z3.BitVecRef, b: z3.BitVecRef, width: int
) -> Tuple[z3.BitVecRef, z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    """Bit-exact simplified ARMv8 ADD/ADDS flags (proven identical to AddWithCarry(a, b, 0))."""
    res = a + b
    n_flag = z3.Extract(width - 1, width - 1, res) == z3.BitVecVal(1, 1)
    z_flag = res == z3.BitVecVal(0, width)
    c_flag = z3.ULT(res, a)
    v_flag = z3.Extract(width - 1, width - 1, (~(a ^ b)) & (a ^ res)) == z3.BitVecVal(1, 1)
    return res, n_flag, z_flag, c_flag, v_flag


def _sub_flags(
    a: z3.BitVecRef, b: z3.BitVecRef, width: int
) -> Tuple[z3.BitVecRef, z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef]:
    """Bit-exact simplified ARMv8 SUB/SUBS flags (proven identical to AddWithCarry(a, ~b, 1))."""
    res = a - b
    n_flag = z3.Extract(width - 1, width - 1, res) == z3.BitVecVal(1, 1)
    z_flag = a == b
    c_flag = z3.UGE(a, b)
    v_flag = z3.Extract(width - 1, width - 1, (a ^ b) & (a ^ res)) == z3.BitVecVal(1, 1)
    return res, n_flag, z_flag, c_flag, v_flag


def _clz_bv(val: z3.BitVecRef, width: int) -> z3.BitVecRef:
    res = z3.BitVecVal(width, width)
    for bit in range(width):
        is_one = z3.Extract(bit, bit, val) == z3.BitVecVal(1, 1)
        res = z3.If(is_one, z3.BitVecVal(width - 1 - bit, width), res)
    return res


def _rbit_bv(val: z3.BitVecRef, width: int) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i, i, val) for i in range(width)])


def _rev_bytes(val: z3.BitVecRef, width: int) -> z3.BitVecRef:
    nbytes = width // 8
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, val) for i in range(nbytes)])


def _vrev_chunks(val: z3.BitVecRef, nbits: int, chunk_bytes: int, elem_bytes: int) -> z3.BitVecRef:
    elems_per_chunk = chunk_bytes // elem_bytes
    nchunks = (nbits // 8) // chunk_bytes
    out_chunks = []
    for ci in range(nchunks):
        c_base = ci * chunk_bytes * 8
        elems = [
            z3.Extract(c_base + (ei + 1) * elem_bytes * 8 - 1, c_base + ei * elem_bytes * 8, val)
            for ei in range(elems_per_chunk)
        ]
        out_chunks.append(z3.Concat(*elems))
    return out_chunks[0] if len(out_chunks) == 1 else z3.Concat(*reversed(out_chunks))


def _tbl_lookup_byte(
    table_bytes: List[z3.BitVecRef], idx: z3.BitVecRef, default_byte: z3.BitVecRef
) -> z3.BitVecRef:
    idx_s = z3.simplify(idx)
    if z3.is_bv_value(idx_s):
        k = idx_s.as_long()
        return table_bytes[k] if k < len(table_bytes) else default_byte
    res = default_byte
    for k in range(len(table_bytes) - 1, -1, -1):
        res = z3.If(idx_s == z3.BitVecVal(k, 8), table_bytes[k], res)
    return res


def _sha256_sigma0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 2) ^ z3.RotateRight(x, 13) ^ z3.RotateRight(x, 22)


def _sha256_sigma1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 6) ^ z3.RotateRight(x, 11) ^ z3.RotateRight(x, 25)


def _sha256_msg_s0(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 7) ^ z3.RotateRight(x, 18) ^ z3.LShR(x, bv32(3))


def _sha256_msg_s1(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.RotateRight(x, 17) ^ z3.RotateRight(x, 19) ^ z3.LShR(x, bv32(10))


def _split_lanes(v: z3.BitVecRef, ebits: int, nlanes: int) -> List[z3.BitVecRef]:
    return [z3.Extract((i + 1) * ebits - 1, i * ebits, v) for i in range(nlanes)]


def _sha256_hash(
    x_v: z3.BitVecRef, y_v: z3.BitVecRef, w_v: z3.BitVecRef, part1: bool
) -> z3.BitVecRef:
    """Exact ARMv8 SHA256hash(x, y, w, part1) operating on four 32-bit lanes."""
    x = _split_lanes(x_v, 32, 4)
    y = _split_lanes(y_v, 32, 4)
    w = _split_lanes(w_v, 32, 4)
    for e in range(4):
        chs = ((y[1] ^ y[2]) & y[0]) ^ y[2]
        maj = (x[0] & x[1]) | ((x[0] | x[1]) & x[2])
        t = y[3] + _sha256_sigma1(y[0]) + chs + w[e]
        x_next = [t + _sha256_sigma0(x[0]) + maj, x[0], x[1], x[2]]
        y_next = [t + x[3], y[0], y[1], y[2]]
        x, y = x_next, y_next
    out = x if part1 else y
    return z3.Concat(out[3], out[2], out[1], out[0])


def _extend_reg(val64: z3.BitVecRef, option: int, width: int) -> z3.BitVecRef:
    if option == 0:
        ext = z3.ZeroExt(56, z3.Extract(7, 0, val64))
    elif option == 1:
        ext = z3.ZeroExt(48, z3.Extract(15, 0, val64))
    elif option == 2:
        ext = z3.ZeroExt(32, z3.Extract(31, 0, val64))
    elif option == 3:
        ext = val64
    elif option == 4:
        ext = z3.SignExt(56, z3.Extract(7, 0, val64))
    elif option == 5:
        ext = z3.SignExt(48, z3.Extract(15, 0, val64))
    elif option == 6:
        ext = z3.SignExt(32, z3.Extract(31, 0, val64))
    else:
        ext = val64
    return ext if width == 64 else z3.Extract(31, 0, ext)


CallHandler = Callable[[SymState, str, List[Tuple[str, z3.BoolRef]]], None]


def _resolve_reloc_addr(
    st: SymState, reloc: Reloc, func: FuncImage
) -> Tuple[z3.BitVecRef, Optional[Tuple[z3.BitVecRef, int]]]:
    """Resolve a relocation to (symbolic_addr, (ro_base, section_offset) | None)."""
    if reloc.target in func.rodata_syms:
        sec_name, sym_addr = func.rodata_syms[reloc.target]
        if sec_name in st.rodata_bases:
            ro_base, sec_base = st.rodata_bases[sec_name]
            off = (sym_addr - sec_base) + reloc.addend
            return z3.simplify(ro_base + bv64(off)), (ro_base, off)
    sym = reloc.target
    if sym not in st.sym_addrs:
        st.sym_addrs[sym] = z3.BitVec(f"sym_{sym}", 64)
    base_sym = st.sym_addrs[sym]
    full = z3.simplify(base_sym + bv64(reloc.addend)) if reloc.addend else base_sym
    return full, None


def _apply_pageoff(
    base_reg: z3.BitVecRef, reloc: Reloc, st: SymState, func: FuncImage
) -> z3.BitVecRef:
    full, ro_info = _resolve_reloc_addr(st, reloc, func)
    if ro_info is not None:
        _, off = ro_info
        return z3.simplify(base_reg + bv64(off & 0xFFF))
    page_base = full & bv64(~0xFFF)
    if base_reg.eq(page_base):
        return full
    return base_reg + (full & bv64(0xFFF))


def _find_text_rodata(st: SymState) -> Optional[Tuple[z3.BitVecRef, int]]:
    for sec_name in ("__TEXT,__text", ".text"):
        if sec_name in st.rodata_bases:
            return st.rodata_bases[sec_name]
    return None


def step_insn(
    st: SymState,
    insn: Insn,
    reloc: Optional[Reloc],
    func: FuncImage,
    call_handler: Optional[CallHandler],
    obligations: List[Tuple[str, z3.BoolRef]],
) -> List[Tuple[str, SymState]]:
    """Execute one AArch64 instruction symbolically. Returns list of (tag, next_state)."""
    width = 64 if insn.sf else 32
    next_pc = st.pc + 4
    op = insn.op

    if op in ("NOP", "PRFM_LIT"):
        st.pc = next_pc
        return [("next", st)]

    if op == "BRK":
        obligations.append((
            f"no_trap_0x{st.pc:x}",
            z3.Not(z3.And(*st.path_conds)) if st.path_conds else z3.BoolVal(False),
        ))
        return []

    if op == "RET":
        st.sync_mem_conds()
        return [("ret", st)]

    if op == "B":
        if reloc is not None:
            if call_handler is None:
                raise RuntimeError(f"tail call {reloc.target} without call contract")
            call_handler(st, reloc.target, obligations)
            st.sync_mem_conds()
            return [("ret", st)]
        st.pc = insn.imm
        return [("next", st)]

    if op == "BR":
        text_ro = _find_text_rodata(st)
        if text_ro is None:
            raise RuntimeError(f"BR without text rodata in {func.name} at 0x{st.pc:x}")
        ro_base, sec_base = text_ro
        target_expr = st.read_reg(insn.rn, 1)
        rel_off = z3.simplify(target_expr - ro_base)
        if z3.is_bv_value(rel_off):
            tpc = sec_base + rel_off.as_long()
            if tpc not in func.insns:
                raise AssertionError(
                    f"[{func.name}] BR target 0x{tpc:x} outside function at 0x{st.pc:x}"
                )
            st.pc = tpc
            return [("next", st)]
        logic = (
            "QF_AUFBV"
            if (_has_array(rel_off) or any(_has_array(c) for c in st.path_conds))
            else "QF_BV"
        )
        s_br = z3.SolverFor(logic)
        s_br.add(*st.path_conds)
        targets: List[int] = []
        for _ in range(256):
            chk = s_br.check()
            if chk == z3.unsat:
                break
            if chk != z3.sat:
                raise AssertionError(f"[{func.name}] BR CFI solver returned {chk} at 0x{st.pc:x}")
            val_v = s_br.model().eval(rel_off, model_completion=True).as_long()
            tpc = sec_base + val_v
            if tpc not in func.insns:
                raise AssertionError(
                    f"[{func.name}] BR target 0x{tpc:x} outside function at 0x{st.pc:x}"
                )
            targets.append(tpc)
            s_br.add(rel_off != bv64(val_v))
        else:
            if s_br.check() != z3.unsat:
                raise AssertionError(f"[{func.name}] BR exceeds 256 jump targets at 0x{st.pc:x}")
        if not targets:
            return []
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        target_eqs = [target_expr == z3.simplify(ro_base + bv64(t - sec_base)) for t in targets]
        obligations.append((f"cfi_br_0x{st.pc:x}", z3.Implies(pcond, z3.Or(*target_eqs))))
        branches: List[Tuple[str, SymState]] = []
        for tpc, eq_t in zip(targets, target_eqs):
            bst = st.clone()
            bst.pc = tpc
            bst.path_conds.append(eq_t)
            bst.sync_mem_conds()
            branches.append(("branch", bst))
        return branches

    if op == "BL":
        target = reloc.target if reloc is not None else func.all_text_syms.get(insn.imm)
        if not target:
            raise RuntimeError(f"unresolved BL target 0x{insn.imm:x} in {func.name}")
        if call_handler is None:
            raise RuntimeError(f"BL {target} in {func.name} has no registered call contract")
        obligations.append((
            f"sp_align_bl_{target}_0x{st.pc:x}",
            z3.Implies(
                z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
                z3.Extract(3, 0, st.sp) == z3.BitVecVal(0, 4),
            ),
        ))
        call_handler(st, target, obligations)
        st.sync_mem_conds()
        st.pc = next_pc
        return [("next", st)]

    if op == "BLR":
        if call_handler is None:
            raise RuntimeError(f"BLR in {func.name} has no indirect call contract")
        obligations.append((
            f"sp_align_blr_0x{st.pc:x}",
            z3.Implies(
                z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
                z3.Extract(3, 0, st.sp) == z3.BitVecVal(0, 4),
            ),
        ))
        call_handler(st, f"__indirect_x{insn.rn}", obligations)
        st.sync_mem_conds()
        st.pc = next_pc
        return [("next", st)]

    if op in ("B_COND", "CBZ", "CBNZ", "TBZ", "TBNZ"):
        if op == "B_COND":
            cond_expr = eval_cond(st, insn.cond)
        elif op == "CBZ":
            cond_expr = st.read_reg(insn.rt, insn.sf) == z3.BitVecVal(0, width)
        elif op == "CBNZ":
            cond_expr = st.read_reg(insn.rt, insn.sf) != z3.BitVecVal(0, width)
        elif op == "TBZ":
            v = st.read_reg(insn.rt, 1)
            cond_expr = z3.Extract(insn.extra, insn.extra, v) == z3.BitVecVal(0, 1)
        else:
            v = st.read_reg(insn.rt, 1)
            cond_expr = z3.Extract(insn.extra, insn.extra, v) == z3.BitVecVal(1, 1)
        taken = st.clone()
        taken.pc = insn.imm
        taken.path_conds.append(cond_expr)
        taken.sync_mem_conds()
        fall = st.clone()
        fall.pc = next_pc
        neg_cond = cond_expr.children()[0] if z3.is_not(cond_expr) else z3.Not(cond_expr)
        fall.path_conds.append(neg_cond)
        fall.sync_mem_conds()
        return [("branch", taken), ("branch", fall)]

    if op in ("ADR", "ADRP"):
        if reloc is not None:
            if op == "ADRP" and "GOT" in reloc.kind:
                val = z3.BitVec(f"gotpage_{reloc.target}", 64)
            else:
                full, ro_info = _resolve_reloc_addr(st, reloc, func)
                if op == "ADRP":
                    if ro_info is not None:
                        ro_base, off = ro_info
                        val = z3.simplify(ro_base + bv64(off & ~0xFFF))
                    else:
                        val = full & bv64(~0xFFF)
                else:
                    val = full
            st.write_reg(insn.rd, val, 1)
        else:
            text_ro = _find_text_rodata(st)
            if text_ro is not None:
                ro_base, sec_base = text_ro
                if op == "ADRP":
                    off = ((st.pc & ~0xFFF) + (insn.imm << 12)) - sec_base
                else:
                    off = (st.pc + insn.imm) - sec_base
                st.write_reg(insn.rd, z3.simplify(ro_base + bv64(off)), 1)
            else:
                base = (st.pc & ~0xFFF) + (insn.imm << 12) if op == "ADRP" else st.pc + insn.imm
                st.write_reg(insn.rd, bv64(base), 1)
        st.pc = next_pc
        return [("next", st)]

    if op == "LDR_LIT":
        if reloc is not None:
            addr, _ = _resolve_reloc_addr(st, reloc, func)
        else:
            text_ro = _find_text_rodata(st)
            if text_ro is None:
                raise RuntimeError(f"LDR literal without text rodata in {func.name} at 0x{st.pc:x}")
            ro_base, sec_base = text_ro
            addr = z3.simplify(ro_base + bv64(insn.imm - sec_base))
        nb = insn.size
        check_mem_access(st, addr, nb, False, obligations, f"ldr_lit_0x{st.pc:x}")
        raw_v = st.mem.load(addr, nb)
        if insn.signed:
            res = z3.SignExt(width - nb * 8, raw_v) if nb * 8 < width else raw_v
        else:
            res = z3.ZeroExt(width - nb * 8, raw_v) if nb * 8 < width else raw_v
        st.write_reg(insn.rt, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("ADD_IMM", "SUB_IMM"):
        if (
            op == "ADD_IMM"
            and reloc is not None
            and ("PAGEOFF" in reloc.kind or "LO12" in reloc.kind)
        ):
            rn_val = st.read_reg(insn.rn, 1, sp_ok=True)
            res = _apply_pageoff(rn_val, reloc, st, func)
            st.write_reg(insn.rd, res, 1, sp_ok=(not insn.set_flags))
            st.pc = next_pc
            return [("next", st)]
        a = st.read_reg(insn.rn, insn.sf, sp_ok=True)
        b = z3.BitVecVal(insn.imm, width)
        if op == "SUB_IMM":
            res, nf, zf, cf, vf = _sub_flags(a, b, width)
        else:
            res, nf, zf, cf, vf = _add_flags(a, b, width)
        st.write_reg(insn.rd, res, insn.sf, sp_ok=(not insn.set_flags))
        if insn.set_flags:
            st.n, st.z, st.c, st.v = nf, zf, cf, vf
        st.pc = next_pc
        return [("next", st)]

    if op in ("MOVZ", "MOVN", "MOVK"):
        if (
            reloc is not None
            and op in ("MOVZ", "MOVK")
            and reloc.kind.startswith("R_AARCH64_MOVW_UABS_G")
        ):
            full, _ = _resolve_reloc_addr(st, reloc, func)
            sh = insn.shift_amt
            chunk = z3.Extract(sh + 15, sh, full)
            if op == "MOVZ":
                lo_z = [z3.BitVecVal(0, sh)] if sh > 0 else []
                hi_z = [z3.BitVecVal(0, 64 - sh - 16)] if sh + 16 < 64 else []
                parts = hi_z + [chunk] + lo_z
                res = parts[0] if len(parts) == 1 else z3.Concat(*parts)
            else:
                cur = st.read_reg(insn.rd, 1)
                parts = []
                if sh + 16 < 64:
                    parts.append(z3.Extract(63, sh + 16, cur))
                parts.append(chunk)
                if sh > 0:
                    parts.append(z3.Extract(sh - 1, 0, cur))
                res = z3.simplify(parts[0] if len(parts) == 1 else z3.Concat(*parts))
            st.write_reg(insn.rd, res, 1)
            st.pc = next_pc
            return [("next", st)]
        val = (insn.imm << insn.shift_amt) & ((1 << width) - 1)
        if op == "MOVZ":
            res = z3.BitVecVal(val, width)
        elif op == "MOVN":
            res = z3.BitVecVal((~val) & ((1 << width) - 1), width)
        else:
            cur = st.read_reg(insn.rd, insn.sf)
            mask = ~((0xFFFF << insn.shift_amt) & ((1 << width) - 1)) & ((1 << width) - 1)
            if z3.is_bv_value(cur):
                res = z3.BitVecVal((cur.as_long() & mask) | val, width)
            else:
                res = (cur & z3.BitVecVal(mask, width)) | z3.BitVecVal(val, width)
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("AND_IMM", "ORR_IMM", "EOR_IMM"):
        a = st.read_reg(insn.rn, insn.sf)
        b = z3.BitVecVal(insn.imm, width)
        res = (a & b) if op == "AND_IMM" else ((a | b) if op == "ORR_IMM" else (a ^ b))
        st.write_reg(insn.rd, res, insn.sf, sp_ok=(not insn.set_flags))
        if insn.set_flags:
            st.n = z3.Extract(width - 1, width - 1, res) == z3.BitVecVal(1, 1)
            st.z = res == z3.BitVecVal(0, width)
            st.c = z3.BoolVal(False)
            st.v = z3.BoolVal(False)
        st.pc = next_pc
        return [("next", st)]

    if op in ("UBFM", "SBFM", "BFM"):
        src = st.read_reg(insn.rn, insn.sf)
        wmask, tmask = decode_bitmasks(insn.extra, insn.imm, insn.shift_amt, insn.sf)
        bot = z3.RotateRight(src, insn.shift_amt) & z3.BitVecVal(wmask, width)
        if op == "UBFM":
            res = bot & z3.BitVecVal(tmask, width)
        elif op == "SBFM":
            top_bit = z3.Extract(insn.imm, insn.imm, src)
            top = z3.If(
                top_bit == z3.BitVecVal(1, 1),
                z3.BitVecVal((1 << width) - 1, width),
                z3.BitVecVal(0, width),
            )
            tm = z3.BitVecVal(tmask, width)
            res = (bot & tm) | (top & ~tm)
        else:
            dst = st.read_reg(insn.rd, insn.sf)
            wm = z3.BitVecVal(wmask, width)
            tm = z3.BitVecVal(tmask, width)
            res = ((dst & ~wm) | bot) & tm | (dst & ~tm)
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op == "EXTR":
        hi = st.read_reg(insn.rn, insn.sf)
        lo = st.read_reg(insn.rm, insn.sf)
        cat = z3.Concat(hi, lo)
        res = z3.Extract(insn.shift_amt + width - 1, insn.shift_amt, cat)
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("AND_REG", "BIC_REG", "ORR_REG", "ORN_REG", "EOR_REG", "EON_REG"):
        a = st.read_reg(insn.rn, insn.sf)
        b = _apply_shift(st.read_reg(insn.rm, insn.sf), insn.shift_type, insn.shift_amt, width)
        if op in ("BIC_REG", "ORN_REG", "EON_REG"):
            b = ~b
        if op.startswith(("AND", "BIC")):
            res = a & b
        elif op.startswith(("ORR", "ORN")):
            res = b if (op == "ORR_REG" and insn.rn == 31) else (a | b)
        else:
            res = a ^ b
        st.write_reg(insn.rd, res, insn.sf)
        if insn.set_flags:
            st.n = z3.Extract(width - 1, width - 1, res) == z3.BitVecVal(1, 1)
            st.z = res == z3.BitVecVal(0, width)
            st.c = z3.BoolVal(False)
            st.v = z3.BoolVal(False)
        st.pc = next_pc
        return [("next", st)]

    if op in ("ADD_REG", "SUB_REG", "ADD_EXT", "SUB_EXT"):
        sp_rn = op.endswith("_EXT")
        a = st.read_reg(insn.rn, insn.sf, sp_ok=sp_rn)
        if op.endswith("_EXT"):
            b = _extend_reg(st.read_reg(insn.rm, 1), insn.extra, width)
            if insn.shift_amt:
                b = b << z3.BitVecVal(insn.shift_amt, width)
        else:
            b = _apply_shift(st.read_reg(insn.rm, insn.sf), insn.shift_type, insn.shift_amt, width)
        if op.startswith("SUB"):
            res, nf, zf, cf, vf = _sub_flags(a, b, width)
        else:
            res, nf, zf, cf, vf = _add_flags(a, b, width)
        st.write_reg(insn.rd, res, insn.sf, sp_ok=(sp_rn and not insn.set_flags))
        if insn.set_flags:
            st.n, st.z, st.c, st.v = nf, zf, cf, vf
        st.pc = next_pc
        return [("next", st)]

    if op in ("ADC", "SBC"):
        a = st.read_reg(insn.rn, insn.sf)
        b = st.read_reg(insn.rm, insn.sf)
        if op == "SBC":
            b = ~b
        res, nf, zf, cf, vf = _add_with_carry(a, b, st.c, width)
        st.write_reg(insn.rd, res, insn.sf)
        if insn.set_flags:
            st.n, st.z, st.c, st.v = nf, zf, cf, vf
        st.pc = next_pc
        return [("next", st)]

    if op in ("CCMP_REG", "CCMN_REG", "CCMP_IMM", "CCMN_IMM"):
        cond_expr = eval_cond(st, insn.cond)
        a = st.read_reg(insn.rn, insn.sf)
        b = (
            st.read_reg(insn.rm, insn.sf)
            if op.endswith("_REG")
            else z3.BitVecVal(insn.imm, width)
        )
        if op.startswith("CCMP"):
            _, nf, zf, cf, vf = _sub_flags(a, b, width)
        else:
            _, nf, zf, cf, vf = _add_flags(a, b, width)
        nzcv = insn.extra
        st.n = z3.If(cond_expr, nf, z3.BoolVal(bool((nzcv >> 3) & 1)))
        st.z = z3.If(cond_expr, zf, z3.BoolVal(bool((nzcv >> 2) & 1)))
        st.c = z3.If(cond_expr, cf, z3.BoolVal(bool((nzcv >> 1) & 1)))
        st.v = z3.If(cond_expr, vf, z3.BoolVal(bool((nzcv >> 0) & 1)))
        st.pc = next_pc
        return [("next", st)]

    if op in ("CSEL", "CSINC", "CSINV", "CSNEG"):
        cond_expr = eval_cond(st, insn.cond)
        t_val = st.read_reg(insn.rn, insn.sf)
        f_val = st.read_reg(insn.rm, insn.sf)
        if op == "CSINC":
            f_val = f_val + z3.BitVecVal(1, width)
        elif op == "CSINV":
            f_val = ~f_val
        elif op == "CSNEG":
            f_val = -f_val
        st.write_reg(insn.rd, z3.If(cond_expr, t_val, f_val), insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("RBIT", "REV16", "REV32", "REV", "CLZ", "CLS"):
        src = st.read_reg(insn.rn, insn.sf)
        if op == "CLZ":
            res = _clz_bv(src, width)
        elif op == "CLS":
            sign = z3.Extract(width - 1, width - 1, src)
            rest = z3.Extract(width - 2, 0, src)
            diff_bits = z3.If(sign == z3.BitVecVal(1, 1), ~rest, rest)
            res = z3.ZeroExt(1, _clz_bv(diff_bits, width - 1))
        elif op == "RBIT":
            res = _rbit_bv(src, width)
        elif op == "REV":
            res = _rev_bytes(src, width)
        elif op == "REV32":
            lo = _rev_bytes(z3.Extract(31, 0, src), 32)
            hi = _rev_bytes(z3.Extract(63, 32, src), 32)
            res = z3.Concat(hi, lo)
        else:
            chunks = []
            for off in range(0, width, 16):
                b0 = z3.Extract(off + 7, off, src)
                b1 = z3.Extract(off + 15, off + 8, src)
                chunks.append(z3.Concat(b0, b1))
            res = z3.Concat(*reversed(chunks))
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("UDIV", "SDIV", "LSLV", "LSRV", "ASRV", "RORV"):
        a = st.read_reg(insn.rn, insn.sf)
        b = st.read_reg(insn.rm, insn.sf)
        mask = z3.BitVecVal(width - 1, width)
        sh = b & mask
        if op == "LSLV":
            res = a << sh
        elif op == "LSRV":
            res = z3.LShR(a, sh)
        elif op == "ASRV":
            res = a >> sh
        elif op == "RORV":
            res = z3.LShR(a, sh) | (a << (z3.BitVecVal(width, width) - sh))
            res = z3.If(sh == z3.BitVecVal(0, width), a, res)
        elif op == "UDIV":
            res = z3.If(b == z3.BitVecVal(0, width), z3.BitVecVal(0, width), z3.UDiv(a, b))
        else:
            min_s = z3.BitVecVal(1 << (width - 1), width)
            neg1 = z3.BitVecVal((1 << width) - 1, width)
            res = z3.If(
                b == z3.BitVecVal(0, width),
                z3.BitVecVal(0, width),
                z3.If(z3.And(a == min_s, b == neg1), min_s, a / b),
            )
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("MADD", "MSUB", "SMADDL", "SMSUBL", "UMADDL", "UMSUBL", "UMULH", "SMULH"):
        if op in ("SMADDL", "SMSUBL", "UMADDL", "UMSUBL"):
            a32 = st.read_reg(insn.rn, 0)
            b32 = st.read_reg(insn.rm, 0)
            c64 = st.read_reg(insn.ra, 1)
            if op.startswith("SM"):
                prod = z3.SignExt(32, a32) * z3.SignExt(32, b32)
            else:
                prod = z3.ZeroExt(32, a32) * z3.ZeroExt(32, b32)
            res = (c64 - prod) if op.endswith("SUBL") else (c64 + prod)
            st.write_reg(insn.rd, res, 1)
            st.pc = next_pc
            return [("next", st)]
        a = st.read_reg(insn.rn, insn.sf)
        b = st.read_reg(insn.rm, insn.sf)
        if op == "MADD":
            c = st.read_reg(insn.ra, insn.sf)
            res = c + a * b
        elif op == "MSUB":
            c = st.read_reg(insn.ra, insn.sf)
            res = c - a * b
        elif op == "UMULH":
            res = z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))
        else:
            res = z3.Extract(127, 64, z3.SignExt(64, a) * z3.SignExt(64, b))
        st.write_reg(insn.rd, res, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op in ("LDP", "STP"):
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        addr = base + bv64(insn.imm) if insn.mode in ("off", "pre") else base
        nb = insn.size
        if op == "STP":
            check_mem_access(st, addr, nb * 2, True, obligations, f"stp_0x{st.pc:x}")
            v1 = st.read_reg(insn.rt, insn.sf)
            v2 = st.read_reg(insn.rt2, insn.sf)
            st.mem = st.mem.store(addr, v1, nb).store(addr + bv64(nb), v2, nb)
        else:
            check_mem_access(st, addr, nb * 2, False, obligations, f"ldp_0x{st.pc:x}")
            v1 = st.mem.load(addr, nb)
            v2 = st.mem.load(addr + bv64(nb), nb)
            if insn.signed:
                st.write_reg(insn.rt, z3.SignExt(32, v1), 1)
                st.write_reg(insn.rt2, z3.SignExt(32, v2), 1)
            else:
                st.write_reg(insn.rt, v1, insn.sf)
                st.write_reg(insn.rt2, v2, insn.sf)
        if insn.mode in ("pre", "post"):
            st.write_reg(insn.rn, base + bv64(insn.imm), 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    if op in ("LDR", "STR"):
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        if (
            reloc is not None
            and insn.mode == "uoff"
            and "GOT" in reloc.kind
            and ("LO12" in reloc.kind or "PAGEOFF" in reloc.kind)
        ):
            if op != "LDR" or insn.size != 8:
                raise AssertionError(f"invalid GOT {op} size={insn.size} at 0x{st.pc:x}")
            full, _ = _resolve_reloc_addr(st, reloc, func)
            st.write_reg(insn.rt, full, 1)
            st.pc = next_pc
            return [("next", st)]
        if (
            reloc is not None
            and insn.mode == "uoff"
            and ("PAGEOFF" in reloc.kind or "LO12" in reloc.kind)
        ):
            addr = _apply_pageoff(base, reloc, st, func)
        elif insn.mode == "reg":
            off_v = _extend_reg(st.read_reg(insn.rm, 1), insn.extra, 64)
            if insn.shift_amt:
                off_v = off_v << bv64(insn.shift_amt)
            addr = base + off_v
        elif insn.mode == "post":
            addr = base
        else:
            addr = base + bv64(insn.imm)
        nb = insn.size
        if op == "STR":
            check_mem_access(st, addr, nb, True, obligations, f"str_0x{st.pc:x}")
            val = st.read_reg(insn.rt, 1 if nb == 8 else 0)
            st.mem = st.mem.store(addr, z3.Extract(nb * 8 - 1, 0, val), nb)
        else:
            check_mem_access(st, addr, nb, False, obligations, f"ldr_0x{st.pc:x}")
            raw_v = st.mem.load(addr, nb)
            if insn.signed:
                res = z3.SignExt(width - nb * 8, raw_v) if nb * 8 < width else raw_v
            else:
                res = z3.ZeroExt(width - nb * 8, raw_v) if nb * 8 < width else raw_v
            st.write_reg(insn.rt, res, insn.sf)
        if insn.mode in ("pre", "post"):
            st.write_reg(insn.rn, base + bv64(insn.imm), 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    if op == "VLDR_LIT":
        if reloc is not None:
            addr, _ = _resolve_reloc_addr(st, reloc, func)
        else:
            text_ro = _find_text_rodata(st)
            if text_ro is None:
                raise RuntimeError(f"SIMD LDR literal without text rodata in {func.name}")
            ro_base, sec_base = text_ro
            addr = z3.simplify(ro_base + bv64(insn.imm - sec_base))
        check_mem_access(st, addr, insn.size, False, obligations, f"vldr_lit_0x{st.pc:x}")
        st.write_vreg(insn.rt, st.mem.load(addr, insn.size))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VLDP", "VSTP"):
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        addr = base + bv64(insn.imm) if insn.mode in ("off", "pre") else base
        nb = insn.size
        if op == "VSTP":
            check_mem_access(st, addr, nb * 2, True, obligations, f"vstp_0x{st.pc:x}")
            v1 = st.read_vreg(insn.rt, nb * 8)
            v2 = st.read_vreg(insn.rt2, nb * 8)
            st.mem = st.mem.store(addr, v1, nb).store(addr + bv64(nb), v2, nb)
        else:
            check_mem_access(st, addr, nb * 2, False, obligations, f"vldp_0x{st.pc:x}")
            st.write_vreg(insn.rt, st.mem.load(addr, nb))
            st.write_vreg(insn.rt2, st.mem.load(addr + bv64(nb), nb))
        if insn.mode in ("pre", "post"):
            st.write_reg(insn.rn, base + bv64(insn.imm), 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VLDR", "VSTR"):
        base = st.read_reg(insn.rn, 1, sp_ok=True)
        if (
            reloc is not None
            and insn.mode == "uoff"
            and ("PAGEOFF" in reloc.kind or "LO12" in reloc.kind)
        ):
            addr = _apply_pageoff(base, reloc, st, func)
        elif insn.mode == "reg":
            off_v = _extend_reg(st.read_reg(insn.rm, 1), insn.extra, 64)
            if insn.shift_amt:
                off_v = off_v << bv64(insn.shift_amt)
            addr = base + off_v
        elif insn.mode == "post":
            addr = base
        else:
            addr = base + bv64(insn.imm)
        nb = insn.size
        if op == "VSTR":
            check_mem_access(st, addr, nb, True, obligations, f"vstr_0x{st.pc:x}")
            st.mem = st.mem.store(addr, st.read_vreg(insn.rt, nb * 8), nb)
        else:
            check_mem_access(st, addr, nb, False, obligations, f"vldr_0x{st.pc:x}")
            st.write_vreg(insn.rt, st.mem.load(addr, nb))
        if insn.mode in ("pre", "post"):
            st.write_reg(insn.rn, base + bv64(insn.imm), 1, sp_ok=True)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VAND", "VBIC", "VORR", "VORN", "VEOR", "VBSL", "VBIT", "VBIF"):
        nbits = 128 if insn.sf else 64
        vn = st.read_vreg(insn.rn, nbits)
        vm = st.read_vreg(insn.rm, nbits)
        if op == "VAND":
            res = vn & vm
        elif op == "VBIC":
            res = vn & ~vm
        elif op == "VORR":
            res = vn | vm
        elif op == "VORN":
            res = vn | ~vm
        elif op == "VEOR":
            res = vn ^ vm
        else:
            vd = st.read_vreg(insn.rd, nbits)
            if op == "VBSL":
                res = (vd & vn) | (~vd & vm)
            elif op == "VBIT":
                res = (vn & vm) | (vd & ~vm)
            else:
                res = (vd & vm) | (vn & ~vm)
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VNOT", "VREV64", "VREV32", "VREV16"):
        nbits = 128 if insn.sf else 64
        vn = st.read_vreg(insn.rn, nbits)
        if op == "VNOT":
            res = ~vn
        elif op == "VREV64":
            res = _vrev_chunks(vn, nbits, 8, insn.size)
        elif op == "VREV32":
            res = _vrev_chunks(vn, nbits, 4, insn.size)
        else:
            res = _vrev_chunks(vn, nbits, 2, 1)
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "VEXT":
        nbits = 128 if insn.sf else 64
        vn = st.read_vreg(insn.rn, nbits)
        vm = st.read_vreg(insn.rm, nbits)
        cat = z3.Concat(vm, vn)
        lo = insn.imm * 8
        st.write_vreg(insn.rd, z3.Extract(lo + nbits - 1, lo, cat))
        st.pc = next_pc
        return [("next", st)]

    if op in ("VTBL", "VTBX"):
        nlanes = 16 if insn.sf else 8
        table_bytes: List[z3.BitVecRef] = []
        for k in range(insn.extra):
            vreg = st.read_vreg((insn.rn + k) % 32, 128)
            for b in range(16):
                table_bytes.append(z3.Extract(b * 8 + 7, b * 8, vreg))
        vm = st.read_vreg(insn.rm, nlanes * 8)
        vd = st.read_vreg(insn.rd, nlanes * 8) if op == "VTBX" else None
        out_bytes = []
        for i in range(nlanes):
            idx_b = z3.Extract(i * 8 + 7, i * 8, vm)
            dflt = z3.Extract(i * 8 + 7, i * 8, vd) if vd is not None else z3.BitVecVal(0, 8)
            out_bytes.append(_tbl_lookup_byte(table_bytes, idx_b, dflt))
        st.write_vreg(insn.rd, z3.Concat(*reversed(out_bytes)))
        st.pc = next_pc
        return [("next", st)]

    if op == "FMOV_G2V":
        if insn.extra == 1:
            lo = st.read_vreg(insn.rd, 64)
            hi = st.read_reg(insn.rn, 1)
            st.write_vreg(insn.rd, z3.Concat(hi, lo))
        else:
            val = st.read_reg(insn.rn, 1 if insn.size == 8 else 0)
            st.write_vreg(insn.rd, val)
        st.pc = next_pc
        return [("next", st)]

    if op == "FMOV_V2G":
        if insn.extra == 1:
            val = z3.Extract(127, 64, st.read_vreg(insn.rn, 128))
            st.write_reg(insn.rd, val, 1)
        else:
            val = st.read_vreg(insn.rn, insn.size * 8)
            st.write_reg(insn.rd, val, 1 if insn.size == 8 else 0)
        st.pc = next_pc
        return [("next", st)]

    if op == "VINS_G":
        ebits = insn.size * 8
        lo = insn.extra * ebits
        hi = lo + ebits - 1
        cur = st.read_vreg(insn.rd, 128)
        src = z3.Extract(ebits - 1, 0, st.read_reg(insn.rn, 1))
        parts: List[z3.BitVecRef] = []
        if hi < 127:
            parts.append(z3.Extract(127, hi + 1, cur))
        parts.append(src)
        if lo > 0:
            parts.append(z3.Extract(lo - 1, 0, cur))
        st.write_vreg(insn.rd, parts[0] if len(parts) == 1 else z3.Concat(*parts))
        st.pc = next_pc
        return [("next", st)]

    if op == "VUMOV":
        ebits = insn.size * 8
        lo = insn.extra * ebits
        elem = z3.Extract(lo + ebits - 1, lo, st.read_vreg(insn.rn, 128))
        w_out = 64 if insn.sf else 32
        val = elem if ebits == w_out else z3.ZeroExt(w_out - ebits, elem)
        st.write_reg(insn.rd, val, insn.sf)
        st.pc = next_pc
        return [("next", st)]

    if op == "VDUP_G":
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        elem = z3.Extract(ebits - 1, 0, st.read_reg(insn.rn, 1))
        st.write_vreg(insn.rd, z3.Concat(*([elem] * (nbits // ebits))))
        st.pc = next_pc
        return [("next", st)]

    if op == "VMOVI":
        pat = bv64(insn.imm)
        res = z3.Concat(pat, pat) if insn.sf else pat
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op in ("VADD", "VSUB"):
        nbits = 128 if insn.sf else 64
        ebits = insn.size * 8
        nlanes = nbits // ebits
        a_lanes = _split_lanes(st.read_vreg(insn.rn, nbits), ebits, nlanes)
        b_lanes = _split_lanes(st.read_vreg(insn.rm, nbits), ebits, nlanes)
        res_lanes = [
            (a + b) if op == "VADD" else (a - b) for a, b in zip(a_lanes, b_lanes)
        ]
        st.write_vreg(insn.rd, z3.Concat(*reversed(res_lanes)))
        st.pc = next_pc
        return [("next", st)]

    if op == "EOR3":
        res = st.read_vreg(insn.rn) ^ st.read_vreg(insn.rm) ^ st.read_vreg(insn.ra)
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "BCAX":
        res = st.read_vreg(insn.rn) ^ (st.read_vreg(insn.rm) & ~st.read_vreg(insn.ra))
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "RAX1":
        vn = _split_lanes(st.read_vreg(insn.rn), 64, 2)
        vm = _split_lanes(st.read_vreg(insn.rm), 64, 2)
        r0 = vn[0] ^ z3.RotateLeft(vm[0], 1)
        r1 = vn[1] ^ z3.RotateLeft(vm[1], 1)
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    if op == "XAR":
        vn = _split_lanes(st.read_vreg(insn.rn), 64, 2)
        vm = _split_lanes(st.read_vreg(insn.rm), 64, 2)
        r0 = z3.RotateRight(vn[0] ^ vm[0], insn.imm)
        r1 = z3.RotateRight(vn[1] ^ vm[1], insn.imm)
        st.write_vreg(insn.rd, z3.Concat(r1, r0))
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA256H":
        res = _sha256_hash(
            st.read_vreg(insn.rd), st.read_vreg(insn.rn), st.read_vreg(insn.rm), part1=True
        )
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA256H2":
        res = _sha256_hash(
            st.read_vreg(insn.rn), st.read_vreg(insn.rd), st.read_vreg(insn.rm), part1=False
        )
        st.write_vreg(insn.rd, res)
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA256SU0":
        d = _split_lanes(st.read_vreg(insn.rd), 32, 4)
        n = _split_lanes(st.read_vreg(insn.rn), 32, 4)
        t = [d[1], d[2], d[3], n[0]]
        r = [d[i] + _sha256_msg_s0(t[i]) for i in range(4)]
        st.write_vreg(insn.rd, z3.Concat(r[3], r[2], r[1], r[0]))
        st.pc = next_pc
        return [("next", st)]

    if op == "SHA256SU1":
        d = _split_lanes(st.read_vreg(insn.rd), 32, 4)
        n = _split_lanes(st.read_vreg(insn.rn), 32, 4)
        m = _split_lanes(st.read_vreg(insn.rm), 32, 4)
        t0 = [n[1], n[2], n[3], m[0]]
        r0 = d[0] + t0[0] + _sha256_msg_s1(m[2])
        r1 = d[1] + t0[1] + _sha256_msg_s1(m[3])
        r2 = d[2] + t0[2] + _sha256_msg_s1(r0)
        r3 = d[3] + t0[3] + _sha256_msg_s1(r1)
        st.write_vreg(insn.rd, z3.Concat(r3, r2, r1, r0))
        st.pc = next_pc
        return [("next", st)]

    from isa_ext import step_ext

    ext_res = step_ext(st, insn, reloc, func, obligations)
    if ext_res is not None:
        return ext_res

    raise RuntimeError(f"unhandled decoded op {op} in {func.name} at 0x{st.pc:x}")
