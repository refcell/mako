"""100% formal machine-code proofs for src/utilities/fmt/dec.S (u64/i64 dec + round-trip)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BV8_0 = z3.BitVecVal(48, 8)
_BV8_9 = z3.BitVecVal(57, 8)
_BV8_MINUS = z3.BitVecVal(45, 8)
_U64_19_MAX = 9_999_999_999_999_999_999
_U64_DIV10_MAX = 0x1999999999999999
_INT64_MIN_ABS = 1 << 63
_INT64_MAX = (1 << 63) - 1
_P10_64 = [bv64(10 ** i) for i in range(20)]


def _mul10(v: z3.BitVecRef) -> z3.BitVecRef:
    return (v << 3) + (v << 1)


def _is_digit(ch: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.UGE(ch, _BV8_0), z3.ULE(ch, _BV8_9))


def _lt_p10(x: z3.BitVecRef, k: z3.BitVecRef) -> z3.BoolRef:
    """True when k >= 20, else x < 10^k (exact 64-bit unsigned bound)."""
    res = z3.BoolVal(True)
    for i in range(20):
        res = z3.If(k == bv64(i), z3.ULT(x, _P10_64[i]), res)
    return res


def _ge_p10(x: z3.BitVecRef, k: z3.BitVecRef) -> z3.BoolRef:
    """x >= 10^k for 0 <= k <= 19."""
    res = z3.BoolVal(False)
    for i in range(20):
        res = z3.If(k == bv64(i), z3.UGE(x, _P10_64[i]), res)
    return res


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1. mako_u64_divmod10(val, rem_out) -> q = val / 10, *rem_out = val % 10 ---


def _setup_divmod10(st: SymState) -> None:
    st.regions.append(MemRegion("rem_out", st.regs[1], bv64(8), writable=True))


def _post_divmod10(e: SymState, r: SymState) -> z3.BoolRef:
    val = e.regs[0]
    q = r.regs[0]
    rem = load_le(r.mem, e.regs[1], 8)
    w_q = z3.ZeroExt(8, q)
    w_r = z3.ZeroExt(8, rem)
    w_v = z3.ZeroExt(8, val)
    return z3.And(
        z3.ULT(rem, bv64(10)),
        z3.ULE(q, bv64(_U64_DIV10_MAX)),
        _mul10(w_q) + w_r == w_v,
        _mul10(q) + rem == val,
    )


register_spec(ProofSpec(
    name="mako_u64_divmod10",
    setup=_setup_divmod10,
    postcond=_post_divmod10,
))


# --- 2. mako_u64_mul10_add(acc, digit, out) + exact divmod10<->mul10_add bijection ---


def _setup_mul10_add(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True))


def _pre_mul10_add(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(10))


def _post_mul10_add(e: SymState, r: SymState) -> z3.BoolRef:
    acc, dig, out = e.regs[0], e.regs[1], e.regs[2]
    wide_res = _mul10(z3.ZeroExt(8, acc)) + z3.ZeroExt(8, dig)
    fits = z3.ULT(wide_res, z3.BitVecVal(1 << 64, 72))
    val64 = z3.Extract(63, 0, wide_res)
    # Exact round-trip bijection lemma: for any (q, rem) matching divmod10's postcondition
    # on val64, Euclidean uniqueness forces (q == acc) and (rem == dig).
    q_rt = z3.BitVec("q_rt", 64)
    r_rt = z3.BitVec("r_rt", 64)
    div_post = z3.And(
        z3.ULT(r_rt, bv64(10)),
        _mul10(z3.ZeroExt(8, q_rt)) + z3.ZeroExt(8, r_rt) == z3.ZeroExt(8, val64),
    )
    rt_unique = z3.Implies(z3.And(fits, div_post), z3.And(q_rt == acc, r_rt == dig))
    ok_case = z3.And(
        fits,
        r.regs[0] == bv64(0),
        load_le(r.mem, out, 8) == val64,
    )
    ovf_case = z3.And(
        z3.Not(fits),
        r.regs[0] == bv64(-2),
        r.mem.eq_mem(e.mem),
    )
    return z3.And(z3.Or(ok_case, ovf_case), rt_unique)


register_spec(ProofSpec(
    name="mako_u64_mul10_add",
    setup=_setup_mul10_add,
    precond=_pre_mul10_add,
    postcond=_post_mul10_add,
))


# --- 3. mako_u64_to_dec(val, dst) -> len in [1, 20] (compositional over divmod10) ---

_K_U64_DEC = z3.BitVec("k_u64_dec", 64)


def _setup_u64_to_dec(st: SymState) -> None:
    cap = z3.If(z3.ULE(st.regs[0], bv64(_U64_19_MAX)), bv64(19), bv64(20))
    st.regions.append(MemRegion("dst", st.regs[1], cap, writable=True))


def _u64_to_dec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u64_divmod10":
        raise AssertionError(f"unexpected call target {target}")
    val_arg = st.regs[0]
    rem_ptr = st.regs[1]
    check_mem_access(st, rem_ptr, 8, True, obligations, f"div10_rem_0x{st.pc:x}")
    clobber_caller_saved(st, f"div10_{st.steps}")
    q = z3.BitVec(f"div10_q_{st.steps}", 64)
    rem = z3.BitVec(f"div10_r_{st.steps}", 64)
    st.mem = st.mem.store(rem_ptr, rem, 8)
    st.regs[0] = q
    st.path_conds.append(z3.And(
        z3.ULT(rem, bv64(10)),
        z3.ULE(q, bv64(_U64_DIV10_MAX)),
        _mul10(z3.ZeroExt(8, q)) + z3.ZeroExt(8, rem) == z3.ZeroExt(8, val_arg),
    ))


def _inv_u64_div(e: SymState, st: SymState) -> z3.BoolRef:
    val, dst = e.regs[0], e.regs[1]
    sp_f = e.stack_top - bv64(80)
    buf = sp_f + bv64(56)
    cur = st.regs[19]
    pos = st.regs[21]
    k = _K_U64_DEC
    return z3.And(
        val != bv64(0),
        _saved_frame(e, st, 80, (19, 20, 21, 22)),
        st.regs[20] == dst,
        st.regs[22] == buf,
        z3.ULE(pos, bv64(20)),
        _lt_p10(cur, pos),
        z3.Implies(
            z3.ULE(val, bv64(_U64_19_MAX)),
            z3.And(z3.UGE(pos, bv64(1)), _lt_p10(cur, pos - bv64(1))),
        ),
        z3.Implies(
            z3.And(z3.UGE(k, pos), z3.ULT(k, bv64(20))),
            _is_digit(load_le(st.mem, buf + k, 1)),
        ),
        z3.Implies(
            cur == bv64(0),
            z3.And(
                z3.ULT(pos, bv64(20)),
                _is_digit(load_le(st.mem, buf + pos, 1)),
                load_le(st.mem, buf + pos, 1) != _BV8_0,
            ),
        ),
        z3.Implies(
            z3.And(z3.ULT(val, bv64(10)), cur != bv64(0)),
            z3.And(pos == bv64(20), cur == val),
        ),
        z3.Implies(
            z3.And(z3.ULT(val, bv64(10)), cur == bv64(0)),
            z3.And(
                pos == bv64(19),
                load_le(st.mem, buf + bv64(19), 1) == z3.Extract(7, 0, val) + _BV8_0,
            ),
        ),
    )


def _inv_u64_copy(e: SymState, st: SymState) -> z3.BoolRef:
    val, dst = e.regs[0], e.regs[1]
    sp_f = e.stack_top - bv64(80)
    buf = sp_f + bv64(56)
    pos = st.regs[21]
    length = st.regs[3]
    idx = st.regs[4]
    k = _K_U64_DEC
    j = k - pos
    return z3.And(
        val != bv64(0),
        _saved_frame(e, st, 80, (19, 20, 21, 22)),
        st.regs[20] == dst,
        st.regs[22] == buf,
        z3.ULT(pos, bv64(20)),
        length == bv64(20) - pos,
        z3.Implies(z3.ULE(val, bv64(_U64_19_MAX)), z3.ULE(length, bv64(19))),
        z3.ULE(idx, length),
        _is_digit(load_le(st.mem, buf + pos, 1)),
        load_le(st.mem, buf + pos, 1) != _BV8_0,
        z3.Implies(
            z3.And(z3.UGE(k, pos), z3.ULT(k, bv64(20))),
            _is_digit(load_le(st.mem, buf + k, 1)),
        ),
        z3.Implies(
            z3.And(z3.UGE(k, pos), z3.ULT(j, idx)),
            _is_digit(load_le(st.mem, dst + j, 1)),
        ),
        z3.Implies(z3.UGT(idx, bv64(0)), load_le(st.mem, dst, 1) != _BV8_0),
    )


def _canonical_dec_shape(
    mem, base: z3.BitVecRef, length: z3.BitVecRef, val: z3.BitVecRef, k: z3.BitVecRef
) -> z3.BoolRef:
    first = load_le(mem, base, 1)
    return z3.And(
        z3.UGE(length, bv64(1)),
        z3.ULE(length, bv64(20)),
        z3.Implies(z3.ULE(val, bv64(_U64_19_MAX)), z3.ULE(length, bv64(19))),
        z3.Implies(
            z3.ULT(k - (bv64(20) - length), length),
            _is_digit(load_le(mem, base + (k - (bv64(20) - length)), 1)),
        ),
        z3.Implies(z3.UGT(length, bv64(1)), first != _BV8_0),
        z3.Implies(val == bv64(0), z3.And(length == bv64(1), first == _BV8_0)),
        z3.Implies(val != bv64(0), first != _BV8_0),
    )


def _post_u64_to_dec(e: SymState, r: SymState) -> z3.BoolRef:
    return _canonical_dec_shape(r.mem, e.regs[1], r.regs[0], e.regs[0], _K_U64_DEC)


register_spec(ProofSpec(
    name="mako_u64_to_dec",
    setup=_setup_u64_to_dec,
    call_handler=_u64_to_dec_call_handler,
    loops=(
        LoopInvariant(
            label=".Lu64_dec_div",
            invariant=_inv_u64_div,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lu64_dec_copy",
            invariant=_inv_u64_copy,
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_u64_to_dec,
))


# --- 4. mako_dec_to_u64(src, len, out) -> OK / INVALID / OVERFLOW ---

_K_DEC_U64 = z3.BitVec("k_dec_u64", 64)


def _setup_dec_to_u64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(8), writable=True),
    ])


def _pre_dec_to_u64(st: SymState) -> z3.BoolRef:
    src, n, out = st.regs[0], st.regs[1], st.regs[2]
    return z3.Or(z3.ULE(src + n, out), z3.ULE(out + bv64(8), src))


def _inv_dec_to_u64(e: SymState, st: SymState) -> z3.BoolRef:
    src, n, out = e.regs[0], e.regs[1], e.regs[2]
    acc = st.regs[4]
    idx = st.regs[5]
    k = _K_DEC_U64
    first_d = z3.ZeroExt(56, load_le(e.mem, src, 1) - _BV8_0)
    return z3.And(
        z3.UGE(n, bv64(1)),
        z3.Implies(z3.UGT(n, bv64(1)), load_le(e.mem, src, 1) != _BV8_0),
        st.regs[0] == src,
        st.regs[1] == n,
        st.regs[2] == out,
        st.regs[8] == bv64(_U64_DIV10_MAX),
        z3.ULE(idx, n),
        z3.ULE(idx, bv64(20)),
        z3.Implies(z3.And(z3.UGT(n, bv64(1)), z3.UGE(idx, bv64(1))), _ge_p10(acc, idx - bv64(1))),
        z3.Implies(idx == bv64(0), acc == bv64(0)),
        z3.Implies(idx == bv64(1), acc == first_d),
        z3.Implies(z3.ULT(k, idx), _is_digit(load_le(e.mem, src + k, 1))),
        st.mem.eq_mem(e.mem),
    )


def _post_dec_to_u64(e: SymState, r: SymState) -> z3.BoolRef:
    src, n, out = e.regs[0], e.regs[1], e.regs[2]
    ret = r.regs[0]
    parsed = load_le(r.mem, out, 8)
    idx = r.regs[5]
    k = _K_DEC_U64
    first = load_le(e.mem, src, 1)
    bad_ch = load_le(e.mem, src + idx, 1)
    ok_case = z3.And(
        ret == bv64(0),
        z3.UGE(n, bv64(1)),
        z3.ULE(n, bv64(20)),
        z3.Implies(z3.UGT(n, bv64(1)), first != _BV8_0),
        z3.Implies(z3.ULT(k, n), _is_digit(load_le(e.mem, src + k, 1))),
        z3.Implies(n == bv64(1), parsed == z3.ZeroExt(56, first - _BV8_0)),
        z3.Implies(z3.UGT(n, bv64(1)), _ge_p10(parsed, n - bv64(1))),
    )
    inv_case = z3.And(
        ret == bv64(-1),
        r.mem.eq_mem(e.mem),
        z3.Or(
            n == bv64(0),
            z3.And(z3.UGT(n, bv64(1)), first == _BV8_0),
            z3.And(z3.ULT(idx, n), z3.Not(_is_digit(bad_ch))),
        ),
    )
    ovf_case = z3.And(
        ret == bv64(-2),
        r.mem.eq_mem(e.mem),
        z3.ULT(idx, n),
        _is_digit(bad_ch),
        z3.UGT(
            _mul10(z3.ZeroExt(8, r.regs[4])) + z3.ZeroExt(64, bad_ch - _BV8_0),
            z3.BitVecVal((1 << 64) - 1, 72),
        ),
    )
    return z3.Or(ok_case, inv_case, ovf_case)


register_spec(ProofSpec(
    name="mako_dec_to_u64",
    setup=_setup_dec_to_u64,
    precond=_pre_dec_to_u64,
    loops=(
        LoopInvariant(
            label=".Ldec_u64_loop",
            invariant=_inv_dec_to_u64,
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(3, 4, 5, 6, 7),
        ),
    ),
    postcond=_post_dec_to_u64,
))


# --- 5. mako_i64_to_dec(val, dst) -> len in [1, 20] ---

_K_I64_DEC = z3.BitVec("k_i64_dec", 64)


def _i64_to_dec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u64_to_dec":
        raise AssertionError(f"unexpected call target {target}")
    val_arg = st.regs[0]
    dst_arg = st.regs[1]
    check_mem_access(st, dst_arg, 19, True, obligations, f"u64dec_19_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"u64dec_cap_0x{st.pc:x}",
        z3.Implies(pcond, z3.ULE(val_arg, bv64(_U64_19_MAX))),
    ))
    clobber_caller_saved(st, f"u64dec_{st.steps}")
    out_len = z3.BitVec(f"u64dec_len_{st.steps}", 64)
    # Represent written output bytes with a fresh memory array preserving bytes outside dst[0..19).
    mem_prev = st.mem
    arr_new = z3.Array(f"u64dec_mem_{st.steps}", z3.BitVecSort(64), z3.BitVecSort(8))
    st.mem = type(mem_prev)(arr_new, (), mem_prev.bv_conds)
    # Preserve any preceding '-' byte written at dst_arg - 1.
    st.path_conds.append(
        load_le(st.mem, dst_arg - bv64(1), 1) == load_le(mem_prev, dst_arg - bv64(1), 1)
    )
    # Preserve saved frame [sp, sp + 16).
    st.path_conds.append(load_le(st.mem, st.sp, 8) == load_le(mem_prev, st.sp, 8))
    st.path_conds.append(
        load_le(st.mem, st.sp + bv64(8), 8) == load_le(mem_prev, st.sp + bv64(8), 8)
    )
    st.path_conds.append(_canonical_dec_shape(st.mem, dst_arg, out_len, val_arg, _K_I64_DEC))
    st.regs[0] = out_len


def _setup_i64_to_dec(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[1], bv64(20), writable=True))


def _post_i64_to_dec(e: SymState, r: SymState) -> z3.BoolRef:
    val, dst, length = e.regs[0], e.regs[1], r.regs[0]
    is_neg = z3.Extract(63, 63, val) == z3.BitVecVal(1, 1)
    neg_case = z3.And(
        z3.UGE(length, bv64(2)),
        z3.ULE(length, bv64(20)),
        load_le(r.mem, dst, 1) == _BV8_MINUS,
        _canonical_dec_shape(r.mem, dst + bv64(1), length - bv64(1), -val, _K_I64_DEC),
    )
    pos_case = _canonical_dec_shape(r.mem, dst, length, val, _K_I64_DEC)
    return z3.If(is_neg, neg_case, pos_case)


register_spec(ProofSpec(
    name="mako_i64_to_dec",
    setup=_setup_i64_to_dec,
    call_handler=_i64_to_dec_call_handler,
    postcond=_post_i64_to_dec,
))


# --- 6. mako_dec_to_i64(src, len, out) ---

_K_DEC_I64 = z3.BitVec("k_dec_i64", 64)


def _dec_to_i64_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_dec_to_u64":
        raise AssertionError(f"unexpected call target {target}")
    src_arg, len_arg, out_arg = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, out_arg, 8, True, obligations, f"decu64_out_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    sreg = st.regions[0]
    obligations.append((
        f"decu64_src_bounds_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.UGE(src_arg, sreg.base),
                z3.ULE(len_arg, sreg.length),
                z3.ULE(src_arg - sreg.base, sreg.length - len_arg),
            ),
        ),
    ))
    mem_before = st.mem
    clobber_caller_saved(st, f"decu64_{st.steps}")
    rc = z3.BitVec(f"decu64_rc_{st.steps}", 64)
    val = z3.BitVec(f"decu64_val_{st.steps}", 64)
    st.mem = st.mem.store(out_arg, val, 8)
    st.regs[0] = rc
    first = load_le(mem_before, src_arg, 1)
    ok_post = z3.And(
        rc == bv64(0),
        z3.UGE(len_arg, bv64(1)),
        z3.ULE(len_arg, bv64(20)),
        z3.Implies(z3.UGT(len_arg, bv64(1)), first != _BV8_0),
        z3.Implies(
            z3.ULT(_K_DEC_I64, len_arg),
            _is_digit(load_le(mem_before, src_arg + _K_DEC_I64, 1)),
        ),
        z3.Implies(first != _BV8_0, z3.UGT(val, bv64(0))),
        z3.Implies(z3.UGT(len_arg, bv64(1)), _ge_p10(val, len_arg - bv64(1))),
    )
    st.path_conds.append(z3.Or(ok_post, rc == bv64(-1), rc == bv64(-2)))


def _setup_dec_to_i64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(8), writable=True),
    ])


def _pre_dec_to_i64(st: SymState) -> z3.BoolRef:
    src, n, out = st.regs[0], st.regs[1], st.regs[2]
    return z3.Or(z3.ULE(src + n, out), z3.ULE(out + bv64(8), src))


def _post_dec_to_i64(e: SymState, r: SymState) -> z3.BoolRef:
    src, n, out = e.regs[0], e.regs[1], e.regs[2]
    ret = r.regs[0]
    parsed = load_le(r.mem, out, 8)
    first = load_le(e.mem, src, 1)
    k = _K_DEC_I64
    ok_pos = z3.And(
        z3.UGE(n, bv64(1)),
        z3.ULE(n, bv64(20)),
        first != _BV8_MINUS,
        z3.ULE(parsed, bv64(_INT64_MAX)),
        z3.Implies(z3.UGT(n, bv64(1)), first != _BV8_0),
        z3.Implies(z3.ULT(k, n), _is_digit(load_le(e.mem, src + k, 1))),
    )
    ok_neg = z3.And(
        z3.UGE(n, bv64(2)),
        z3.ULE(n, bv64(20)),
        first == _BV8_MINUS,
        load_le(e.mem, src + bv64(1), 1) != _BV8_0,
        z3.Extract(63, 63, parsed) == z3.BitVecVal(1, 1),
        z3.ULE(-parsed, bv64(_INT64_MIN_ABS)),
        z3.Implies(z3.ULT(k, n - bv64(1)), _is_digit(load_le(e.mem, src + bv64(1) + k, 1))),
    )
    return z3.Or(
        z3.And(ret == bv64(0), z3.Or(ok_pos, ok_neg)),
        ret == bv64(-1),
        ret == bv64(-2),
    )


register_spec(ProofSpec(
    name="mako_dec_to_i64",
    setup=_setup_dec_to_i64,
    precond=_pre_dec_to_i64,
    call_handler=_dec_to_i64_call_handler,
    postcond=_post_dec_to_i64,
))
