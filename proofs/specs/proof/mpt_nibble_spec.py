"""100% formal machine-code proofs for src/proof/mpt/nibble.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_RLP_SYNTAX = bv64(-5)
_MAKO_ERR_RLP_CANON = bv64(-6)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


# --- 1. mako_mpt_unpack_key32 ---

def _setup_unpack(st: SymState) -> None:
    st.regions.append(MemRegion("nibs", st.regs[0], bv64(64), writable=True))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))
    st.sym_addrs["k_idx"] = z3.BitVec("k_idx", 64)


def _unpack_inv(e: SymState, st: SymState) -> z3.BoolRef:
    nibs, key = e.regs[0], e.regs[1]
    k = e.sym_addrs["k_idx"]
    b_k = load_le(st.mem, key + k, 1)
    hi_k = z3.LShR(b_k, z3.BitVecVal(4, 8))
    lo_k = b_k & z3.BitVecVal(0x0F, 8)
    return z3.And(
        st.regs[0] == nibs,
        st.regs[1] == key,
        z3.ULE(st.regs[2], bv64(32)),
        z3.Implies(
            z3.ULT(k, st.regs[2]),
            z3.And(
                load_le(st.mem, nibs + (k << bv64(1)), 1) == hi_k,
                load_le(st.mem, nibs + (k << bv64(1)) + bv64(1), 1) == lo_k,
            ),
        ),
        z3.Implies(
            z3.ULT(k, bv64(32)),
            load_le(st.mem, key + k, 1) == load_le(e.mem, key + k, 1),
        ),
    )


def _unpack_post(e: SymState, r: SymState) -> z3.BoolRef:
    nibs, key = e.regs[0], e.regs[1]
    k = e.sym_addrs["k_idx"]
    b_k = load_le(e.mem, key + k, 1)
    hi_k = z3.LShR(b_k, z3.BitVecVal(4, 8))
    lo_k = b_k & z3.BitVecVal(0x0F, 8)
    return z3.Implies(
        z3.ULT(k, bv64(32)),
        z3.And(
            load_le(r.mem, nibs + (k << bv64(1)), 1) == hi_k,
            load_le(r.mem, nibs + (k << bv64(1)) + bv64(1), 1) == lo_k,
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_unpack_key32",
    setup=_setup_unpack,
    precond=lambda st: _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(32)),
    loops=(
        LoopInvariant(
            label=".Lmuk_loop",
            invariant=_unpack_inv,
            variant=lambda e, st: bv64(32) - st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6),
            havoc_mem=True,
        ),
    ),
    postcond=_unpack_post,
))


# --- 2. mako_mpt_nibble_match ---

def _setup_nmatch(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], st.regs[2], writable=False))
    st.regions.append(MemRegion("b", st.regs[1], st.regs[2], writable=False))
    st.sym_addrs["k_idx"] = z3.BitVec("k_idx", 64)


def _nmatch_inv(e: SymState, st: SymState) -> z3.BoolRef:
    a, b, n = e.regs[0], e.regs[1], e.regs[2]
    k = e.sym_addrs["k_idx"]
    return z3.And(
        st.regs[0] == a,
        st.regs[1] == b,
        st.regs[2] == n,
        z3.ULE(st.regs[3], n),
        st.mem.eq_mem(e.mem),
        z3.Implies(z3.ULT(k, st.regs[3]), load_le(e.mem, a + k, 1) == load_le(e.mem, b + k, 1)),
    )


def _nmatch_post(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, n = e.regs[0], e.regs[1], e.regs[2]
    k = e.sym_addrs["k_idx"]
    m = r.regs[0]
    return z3.And(
        z3.ULE(m, n),
        z3.Implies(z3.ULT(k, m), load_le(e.mem, a + k, 1) == load_le(e.mem, b + k, 1)),
        z3.Implies(z3.ULT(m, n), load_le(e.mem, a + m, 1) != load_le(e.mem, b + m, 1)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_mpt_nibble_match",
    setup=_setup_nmatch,
    loops=(
        LoopInvariant(
            label=".Lmnm_loop",
            invariant=_nmatch_inv,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=_nmatch_post,
))


# --- 3. mako_mpt_hp_decode ---

def _setup_hp(st: SymState) -> None:
    st.regions.append(MemRegion("hp", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out_nibs", st.regs[2], st.regs[3], writable=True))
    st.regions.append(MemRegion("out_is_leaf", st.regs[4], bv64(8), writable=True))


def _hp_pre(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        _disjoint(st.regs[0], st.regs[1], st.regs[4], bv64(8)),
        _disjoint(st.regs[2], st.regs[3], st.regs[4], bv64(8)),
    )


def _hp_inv(e: SymState, st: SymState) -> z3.BoolRef:
    hp, hp_len, out_n, cap, out_leaf = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    b0 = z3.ZeroExt(56, load_le(e.mem, hp, 1))
    flags = z3.LShR(b0, bv64(4))
    is_leaf = z3.LShR(flags, bv64(1))
    is_odd = flags & bv64(1)
    low = b0 & bv64(0x0F)
    return z3.And(
        st.regs[0] == hp,
        st.regs[1] == hp_len,
        st.regs[2] == out_n,
        st.regs[3] == cap,
        st.regs[4] == out_leaf,
        z3.UGE(hp_len, bv64(1)),
        z3.ULE(flags, bv64(3)),
        z3.ULE(is_odd, cap),
        z3.ULE(hp_len - bv64(1), z3.LShR(cap - is_odd, bv64(1))),
        z3.UGE(st.regs[13], bv64(1)),
        z3.ULE(st.regs[13], hp_len),
        st.regs[12] == is_odd + ((st.regs[13] - bv64(1)) << bv64(1)),
        st.regs[8] == is_leaf,
        z3.Implies(is_odd == bv64(0), low == bv64(0)),
    )


def _hp_post(e: SymState, r: SymState) -> z3.BoolRef:
    hp, hp_len, cap, out_leaf = e.regs[0], e.regs[1], e.regs[3], e.regs[4]
    b0 = z3.ZeroExt(56, load_le(e.mem, hp, 1))
    flags = z3.LShR(b0, bv64(4))
    low = b0 & bv64(0x0F)
    is_leaf = z3.LShR(flags, bv64(1))
    is_odd = flags & bv64(1)
    total = is_odd + ((hp_len - bv64(1)) << bv64(1))
    fits = z3.And(z3.ULE(is_odd, cap), z3.ULE(hp_len - bv64(1), z3.LShR(cap - is_odd, bv64(1))))
    return z3.If(
        z3.Or(hp_len == bv64(0), z3.UGT(flags, bv64(3))),
        r.regs[0] == _MAKO_ERR_INVALID,
        z3.If(
            z3.And(is_odd == bv64(0), low != bv64(0)),
            r.regs[0] == _MAKO_ERR_RLP_CANON,
            z3.If(
                z3.Not(fits),
                r.regs[0] == _MAKO_ERR_BOUNDS,
                z3.And(
                    r.regs[0] == total,
                    z3.ULE(r.regs[0], cap),
                    load_le(r.mem, out_leaf, 8) == is_leaf,
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_hp_decode",
    setup=_setup_hp,
    precond=_hp_pre,
    loops=(
        LoopInvariant(
            label=".Lmhp_loop",
            invariant=_hp_inv,
            variant=lambda e, st: e.regs[1] - st.regs[13],
            havoc_regs=(5, 6, 7, 8, 9, 10, 11, 12, 13),
            havoc_mem=True,
        ),
    ),
    postcond=_hp_post,
))


# --- 4. mako_mpt_read_be_u64 ---

def _setup_be64(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0], st.regs[1], writable=False))


def _be_n(mem, p: z3.BitVecRef, n: int) -> z3.BitVecRef:
    bs = [load_le(mem, p + bv64(i), 1) for i in range(n)]
    raw = bs[0] if n == 1 else z3.Concat(*bs)
    return raw if n == 8 else z3.ZeroExt(64 - 8 * n, raw)


def _post_be64(e: SymState, r: SymState) -> z3.BoolRef:
    p, n = e.regs[0], e.regs[1]
    expr = _be_n(e.mem, p, 8)
    for k in range(7, 0, -1):
        expr = z3.If(n == bv64(k), _be_n(e.mem, p, k), expr)
    return z3.And(r.regs[0] == expr, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_mpt_read_be_u64",
    setup=_setup_be64,
    precond=lambda st: z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(8))),
    postcond=_post_be64,
))


# --- 5. mako_mpt_rlp_item ---

def _setup_rlp(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out_is_list", st.regs[2], bv64(8), writable=True))
    st.regions.append(MemRegion("out_hdr", st.regs[3], bv64(8), writable=True))
    st.regions.append(MemRegion("out_pay", st.regs[4], bv64(8), writable=True))


def _rlp_pre(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[2], bv64(8), st.regs[3], bv64(8)),
        _disjoint(st.regs[2], bv64(8), st.regs[4], bv64(8)),
        _disjoint(st.regs[3], bv64(8), st.regs[4], bv64(8)),
    )


def _rlp_long_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_mpt_read_be_u64":
        raise AssertionError(f"unexpected target {target}")
    p, n = st.regs[0], st.regs[1]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"be64_nbytes_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(8)))),
    ))
    buf_r = st.regions[0]
    obligations.append((
        f"be64_bounds_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.UGE(p, buf_r.base),
                z3.ULE(n, buf_r.length),
                z3.ULE(p - buf_r.base, buf_r.length - n),
            ),
        ),
    ))
    clobber_caller_saved(st, f"be64_{st.steps}")
    st.regs[0] = z3.BitVec(f"be64_val_{st.steps}", 64)


def _rlp_long_pre(st: SymState) -> z3.BoolRef:
    return z3.And(
        _rlp_pre(st),
        z3.Or(st.regs[5] == bv64(0), st.regs[5] == bv64(1)),
        z3.UGE(st.regs[6], bv64(1)),
        z3.ULE(st.regs[6], bv64(8)),
    )


def _rlp_item_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_mpt_rlp_long":
        raise AssertionError(f"unexpected target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"rlp_long_args_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.Or(st.regs[5] == bv64(0), st.regs[5] == bv64(1)),
                z3.UGE(st.regs[6], bv64(1)),
                z3.ULE(st.regs[6], bv64(8)),
            ),
        ),
    ))
    flen, o_list_p, o_hdr_p, o_pay_p = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    is_list_v, hdr_v = st.regs[5], st.regs[6] + bv64(1)
    pay_v = z3.BitVec(f"rlp_lpay_{st.steps}", 64)
    res = z3.BitVec(f"rlp_lret_{st.steps}", 64)
    st.mem = (
        st.mem.store(o_list_p, is_list_v, 8)
        .store(o_hdr_p, hdr_v, 8)
        .store(o_pay_p, pay_v, 8)
    )
    clobber_caller_saved(st, f"rlpl_{st.steps}")
    st.path_conds.append(
        z3.Or(res == _MAKO_OK, res == _MAKO_ERR_RLP_CANON, res == _MAKO_ERR_BOUNDS)
    )
    st.path_conds.append(z3.Implies(
        res == _MAKO_OK,
        z3.And(z3.ULE(hdr_v, flen), z3.ULE(pay_v, flen - hdr_v)),
    ))
    st.regs[0] = res


def _rlp_post(e: SymState, r: SymState) -> z3.BoolRef:
    flen = e.regs[1]
    o_list = load_le(r.mem, e.regs[2], 8)
    o_hdr = load_le(r.mem, e.regs[3], 8)
    o_pay = load_le(r.mem, e.regs[4], 8)
    valid_ok = z3.And(
        z3.Or(o_list == bv64(0), o_list == bv64(1)),
        z3.ULE(o_hdr, bv64(9)),
        z3.ULE(o_hdr, flen),
        z3.ULE(o_pay, flen - o_hdr),
        z3.Or(o_hdr != bv64(0), o_pay == bv64(1)),
    )
    return z3.And(
        z3.Or(
            r.regs[0] == _MAKO_OK,
            r.regs[0] == _MAKO_ERR_RLP_SYNTAX,
            r.regs[0] == _MAKO_ERR_RLP_CANON,
            r.regs[0] == _MAKO_ERR_BOUNDS,
        ),
        z3.Implies(r.regs[0] == _MAKO_OK, valid_ok),
        z3.Implies(flen == bv64(0), r.regs[0] == _MAKO_ERR_RLP_SYNTAX),
    )


register_spec(ProofSpec(
    name="mako_mpt_rlp_long",
    setup=_setup_rlp,
    precond=_rlp_long_pre,
    call_handler=_rlp_long_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_RLP_CANON, r.regs[0] == _MAKO_ERR_BOUNDS
        ),
        z3.Implies(r.regs[0] == _MAKO_OK, z3.And(
            load_le(r.mem, e.regs[2], 8) == e.regs[5],
            load_le(r.mem, e.regs[3], 8) == e.regs[6] + bv64(1),
            z3.ULE(e.regs[6] + bv64(1), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1] - (e.regs[6] + bv64(1))),
        )),
    ),
))


register_spec(ProofSpec(
    name="mako_mpt_rlp_item",
    setup=_setup_rlp,
    precond=_rlp_pre,
    call_handler=_rlp_item_call_handler,
    postcond=_rlp_post,
))


# --- 6. Empty root & Keccak empty hash checks ---

_EMPTY_ROOT_BYTES = bytes.fromhex(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
)
_KECCAK_EMPTY_BYTES = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)


def _setup_hash32(st: SymState) -> None:
    st.regions.append(MemRegion("hash", st.regs[0], bv64(32), writable=False))


def _post_const_hash(expected: bytes):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        eq = z3.And(
            *[
                load_le(e.mem, e.regs[0] + bv64(i), 1) == z3.BitVecVal(expected[i], 8)
                for i in range(32)
            ]
        )
        return z3.And(r.regs[0] == z3.If(eq, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))
    return _post


register_spec(ProofSpec(
    name="mako_mpt_is_empty_root",
    setup=_setup_hash32,
    postcond=_post_const_hash(_EMPTY_ROOT_BYTES),
))

register_spec(ProofSpec(
    name="mako_mpt_is_keccak_empty",
    setup=_setup_hash32,
    postcond=_post_const_hash(_KECCAK_EMPTY_BYTES),
))
