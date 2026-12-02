"""100% formal machine-code proofs for src/execution/trie/nibbles.S (incl. HP bijection)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# MPT keys/paths are bounded (Ethereum keys <= 32B / 64 nibbles; we prove up to 4096B).
_MAX_LEN = bv64(4096)

# Skolemized index variables (universally quantified by Z3 UNSAT refutation).
_Q_CP = z3.BitVec("_q_cp", 64)
_Q_PACK_V = z3.BitVec("_q_pack_v", 64)
_Q_PACK_RT = z3.BitVec("_q_pack_rt", 64)
_Q_UNPACK_RT = z3.BitVec("_q_unpack_rt", 64)
_Q_HP_ENC = z3.BitVec("_q_hp_enc", 64)
_Q_HP_DEC = z3.BitVec("_q_hp_dec", 64)


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _unpack_byte_at(
    m0: z3.ArrayRef, src: z3.BitVecRef, nib_idx: z3.BitVecRef
) -> z3.BitVecRef:
    b = z3.Select(m0, src + z3.LShR(nib_idx, 1))
    return z3.If(
        (nib_idx & bv64(1)) == bv64(0),
        z3.LShR(b, 4),
        b & z3.BitVecVal(0xF, 8),
    )


def _unpack_mem(
    m0: z3.ArrayRef, dst: z3.BitVecRef, src: z3.BitVecRef, byte_count: z3.BitVecRef
) -> z3.ArrayRef:
    a = z3.BitVec("_up_a", 64)
    in_dst = z3.And(z3.UGE(a, dst), z3.ULT(a - dst, byte_count << 1))
    return z3.Lambda([a], z3.If(in_dst, _unpack_byte_at(m0, src, a - dst), z3.Select(m0, a)))


def _pack_byte_at(
    m0: z3.ArrayRef, nib: z3.BitVecRef, pair_idx: z3.BitVecRef
) -> z3.BitVecRef:
    hi = z3.Select(m0, nib + (pair_idx << 1))
    lo = z3.Select(m0, nib + (pair_idx << 1) + bv64(1))
    return (hi << 4) | lo


def _pack_mem(
    m0: z3.ArrayRef, dst: z3.BitVecRef, nib: z3.BitVecRef, pair_count: z3.BitVecRef
) -> z3.ArrayRef:
    a = z3.BitVec("_pk_a", 64)
    in_dst = z3.And(z3.UGE(a, dst), z3.ULT(a - dst, pair_count))
    return z3.Lambda([a], z3.If(in_dst, _pack_byte_at(m0, nib, a - dst), z3.Select(m0, a)))


def _hp_enc_byte(
    m0: z3.ArrayRef,
    nib: z3.BitVecRef,
    nib_len: z3.BitVecRef,
    is_leaf: z3.BitVecRef,
    j: z3.BitVecRef,
) -> z3.BitVecRef:
    """Pure mathematical Yellow Paper Appendix C HP encoding byte at index j."""
    is_odd = (nib_len & bv64(1)) == bv64(1)
    flag8 = z3.If(is_leaf != bv64(0), z3.BitVecVal(0x20, 8), z3.BitVecVal(0x00, 8))
    hdr = z3.If(is_odd, flag8 | z3.BitVecVal(0x10, 8) | z3.Select(m0, nib), flag8)
    sidx = ((j - bv64(1)) << 1) + (nib_len & bv64(1))
    hi = z3.Select(m0, nib + sidx)
    lo = z3.Select(m0, nib + sidx + bv64(1))
    return z3.If(j == bv64(0), hdr, (hi << 4) | lo)


def _hp_dec_nib(m0: z3.ArrayRef, src: z3.BitVecRef, k: z3.BitVecRef) -> z3.BitVecRef:
    """Pure mathematical Yellow Paper Appendix C HP decoding nibble at index k."""
    b0 = z3.Select(m0, src)
    is_odd = (z3.LShR(b0, 4) & z3.BitVecVal(1, 8)) == z3.BitVecVal(1, 8)
    odd_k = k - bv64(1)
    odd_n = _unpack_byte_at(m0, src + bv64(1), odd_k)
    even_n = _unpack_byte_at(m0, src + bv64(1), k)
    return z3.If(is_odd, z3.If(k == bv64(0), b0 & z3.BitVecVal(0xF, 8), odd_n), even_n)


def _nib_ok(mem: z3.ArrayRef, addr: z3.BitVecRef) -> z3.BoolRef:
    return (z3.Select(mem, addr) & z3.BitVecVal(0xF0, 8)) == z3.BitVecVal(0, 8)


# ---------------------------------------------------------------------------
# 1. mako_trie_key_to_nibbles
# ---------------------------------------------------------------------------
def _setup_unpack(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2] << 1, writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_unpack(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], _MAX_LEN),
        _disjoint(st.regs[0], st.regs[2] << 1, st.regs[1], st.regs[2]),
    )


def _inv_unpack(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.mem.to_z3_array() == _unpack_mem(e.mem.base, e.regs[0], e.regs[1], st.regs[3]),
    )


def _post_unpack(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    mr = r.mem.to_z3_array()
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    q = _Q_UNPACK_RT
    hi = z3.Select(mr, dst + (q << 1))
    lo = z3.Select(mr, dst + (q << 1) + bv64(1))
    return z3.And(
        r.regs[0] == (n << 1),
        mr == _unpack_mem(m0, dst, src, n),
        z3.Implies(
            z3.ULT(q, n),
            z3.And(
                _nib_ok(mr, dst + (q << 1)),
                _nib_ok(mr, dst + (q << 1) + bv64(1)),
                ((hi << 4) | lo) == z3.Select(m0, src + q),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_key_to_nibbles",
    setup=_setup_unpack,
    precond=_pre_unpack,
    loops=(
        LoopInvariant(
            label=".Lnib_unpack_loop",
            invariant=_inv_unpack,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7),
            havoc_mem=True,
        ),
    ),
    postcond=_post_unpack,
))


# ---------------------------------------------------------------------------
# 2. mako_trie_nibbles_to_key
# ---------------------------------------------------------------------------
def _setup_pack(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], z3.LShR(st.regs[2], 1), writable=True),
        MemRegion("nibbles", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_pack(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], _MAX_LEN),
        _disjoint(st.regs[0], z3.LShR(st.regs[2], 1), st.regs[1], st.regs[2]),
    )


def _inv_pack(e: SymState, st: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    pairs = z3.LShR(e.regs[2], 1)
    i = st.regs[4]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == pairs,
        (e.regs[2] & bv64(1)) == bv64(0),
        z3.ULE(i, pairs),
        z3.Implies(z3.ULT(_Q_PACK_V, i << 1), _nib_ok(m0, e.regs[1] + _Q_PACK_V)),
        st.mem.to_z3_array() == _pack_mem(m0, e.regs[0], e.regs[1], i),
    )


def _post_pack(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    mr = r.mem.to_z3_array()
    dst, nib, n = e.regs[0], e.regs[1], e.regs[2]
    pairs = z3.LShR(n, 1)
    is_err = r.regs[0] == bv64(-1)
    bad_idx = r.regs[4] << 1
    bad_witness = z3.And(
        z3.ULT(r.regs[4], pairs),
        z3.Or(z3.Not(_nib_ok(m0, nib + bad_idx)), z3.Not(_nib_ok(m0, nib + bad_idx + bv64(1)))),
    )
    err_justified = z3.Or((n & bv64(1)) == bv64(1), bad_witness)
    q = _Q_PACK_RT
    pb = z3.Select(mr, dst + q)
    rt_ok = z3.Implies(
        z3.And(
            z3.ULT(q, pairs),
            _nib_ok(m0, nib + (q << 1)),
            _nib_ok(m0, nib + (q << 1) + bv64(1)),
        ),
        z3.And(
            z3.LShR(pb, 4) == z3.Select(m0, nib + (q << 1)),
            (pb & z3.BitVecVal(0xF, 8)) == z3.Select(m0, nib + (q << 1) + bv64(1)),
        ),
    )
    ok_post = z3.And(
        (n & bv64(1)) == bv64(0),
        r.regs[0] == pairs,
        z3.Implies(z3.ULT(_Q_PACK_V, n), _nib_ok(m0, nib + _Q_PACK_V)),
        mr == _pack_mem(m0, dst, nib, pairs),
        rt_ok,
    )
    return z3.If(is_err, err_justified, ok_post)


register_spec(ProofSpec(
    name="mako_trie_nibbles_to_key",
    setup=_setup_pack,
    precond=_pre_pack,
    loops=(
        LoopInvariant(
            label=".Ln2k_loop",
            invariant=_inv_pack,
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8),
            havoc_mem=True,
        ),
    ),
    postcond=_post_pack,
))


# ---------------------------------------------------------------------------
# 3. mako_trie_common_prefix (quantifier-free via Skolem _Q_CP)
# ---------------------------------------------------------------------------
def _setup_cp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[1], writable=False),
        MemRegion("b", st.regs[2], st.regs[3], writable=False),
    ])


def _inv_cp(e: SymState, st: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    min_len = z3.If(z3.ULT(e.regs[1], e.regs[3]), e.regs[1], e.regs[3])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == min_len,
        z3.ULE(st.regs[5], min_len),
        st.mem.eq_mem(e.mem),
        z3.Implies(
            z3.ULT(_Q_CP, st.regs[5]),
            z3.Select(m0, e.regs[0] + _Q_CP) == z3.Select(m0, e.regs[2] + _Q_CP),
        ),
    )


def _post_cp(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    min_len = z3.If(z3.ULT(e.regs[1], e.regs[3]), e.regs[1], e.regs[3])
    k = r.regs[0]
    return z3.And(
        z3.ULE(k, min_len),
        z3.Implies(
            z3.ULT(_Q_CP, k),
            z3.Select(m0, e.regs[0] + _Q_CP) == z3.Select(m0, e.regs[2] + _Q_CP),
        ),
        z3.Implies(
            z3.ULT(k, min_len),
            z3.Select(m0, e.regs[0] + k) != z3.Select(m0, e.regs[2] + k),
        ),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_trie_common_prefix",
    setup=_setup_cp,
    loops=(
        LoopInvariant(
            label=".Lcp_loop",
            invariant=_inv_cp,
            variant=lambda e, st: st.regs[4] - st.regs[5],
            havoc_regs=(5, 6, 7),
            havoc_mem=False,
        ),
    ),
    postcond=_post_cp,
))


# ---------------------------------------------------------------------------
# 4. mako_trie_hp_encode (compositional over mako_trie_nibbles_to_key + HP bijection)
# ---------------------------------------------------------------------------
def _setup_hp_enc(st: SymState) -> None:
    out_len = z3.LShR(st.regs[2], 1) + bv64(1)
    st.regions.extend([
        MemRegion("dst", st.regs[0], out_len, writable=True),
        MemRegion("nibbles", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_hp_enc(st: SymState) -> z3.BoolRef:
    out_len = z3.LShR(st.regs[2], 1) + bv64(1)
    return z3.And(
        z3.ULE(st.regs[2], _MAX_LEN),
        _disjoint(st.regs[0], out_len, st.regs[1], st.regs[2]),
    )


def _hp_enc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    """Quantifier-free compositional contract for already-proved mako_trie_nibbles_to_key."""
    if target != "mako_trie_nibbles_to_key":
        raise AssertionError(f"unexpected call target {target} in mako_trie_hp_encode")
    dst_p, nib_p, n_len = st.regs[0], st.regs[1], st.regs[2]
    pairs = z3.LShR(n_len, 1)
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    # 1. Prove callee preconditions and caller writable-region bounds.
    pre_ok = z3.And(
        z3.ULE(n_len, _MAX_LEN),
        (n_len & bv64(1)) == bv64(0),
        _disjoint(dst_p, pairs, nib_p, n_len),
        z3.ULE(dst_p, dst_p + pairs),
        z3.ULE(nib_p, nib_p + n_len),
    )
    obligations.append((f"callee_n2k_pre_0x{st.pc:x}", z3.Implies(pcond, pre_ok)))
    caller_dst = st.regions[0]
    in_dst = z3.And(
        z3.UGE(dst_p, caller_dst.base),
        z3.ULE(pairs, caller_dst.length),
        z3.ULE(dst_p - caller_dst.base, caller_dst.length - pairs),
    )
    obligations.append((f"callee_n2k_dst_bounds_0x{st.pc:x}", z3.Implies(pcond, in_dst)))

    # 2. Resolve caller's saved stack & header via SymMem (O(1), zero Store-chain nesting).
    saved_fp = st.mem.load(st.sp, 8)
    saved_lr = st.mem.load(st.sp + bv64(8), 8)
    hdr_byte = st.mem.load(caller_dst.base, 1)
    # Input nibbles are read-only and disjoint from stack and dst, so they live untouched in base.
    m_in = st.mem.base
    ok = z3.Bool(f"n2k_ok_{st.steps}")
    bad_p = z3.BitVec(f"n2k_bad_{st.steps}", 64)
    m_after = z3.Array(f"n2k_mem_{st.steps}", BV64, BV8)
    # Instantiate callee's proven universal postcondition at the verification probe indices.
    probes = [
        _Q_HP_ENC - bv64(1),
        z3.LShR(_Q_HP_ENC, 1),
        z3.LShR(_Q_HP_ENC - bv64(1), 1),
    ]
    for p_idx in probes:
        st.path_conds.append(
            z3.Implies(
                z3.And(ok, z3.ULT(p_idx, pairs)),
                z3.And(
                    _nib_ok(m_in, nib_p + (p_idx << 1)),
                    _nib_ok(m_in, nib_p + (p_idx << 1) + bv64(1)),
                    z3.Select(m_after, dst_p + p_idx) == _pack_byte_at(m_in, nib_p, p_idx),
                ),
            )
        )
    st.path_conds.append(
        z3.Implies(
            z3.Not(ok),
            z3.And(z3.ULT(bad_p, n_len), z3.Not(_nib_ok(m_in, nib_p + bad_p))),
        )
    )
    # Callee preserves stack [sp, sp+16) and dst[0] (both disjoint from [dst_p, dst_p+pairs)).
    st.mem = (
        SymMem(m_after)
        .store(st.sp, saved_fp, 8)
        .store(st.sp + bv64(8), saved_lr, 8)
        .store(caller_dst.base, hdr_byte, 1)
    )
    st.sym_addrs["__n2k_bad"] = nib_p + bad_p
    st.sym_addrs["__n2k_dst0"] = caller_dst.base
    clobber_caller_saved(st, f"n2k_{st.steps}")
    st.regs[0] = z3.If(ok, pairs, bv64(-1))


def _post_hp_enc(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    dst, nib, n, leaf = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    out_len = z3.LShR(n, 1) + bv64(1)
    q = _Q_HP_ENC
    is_err = r.regs[0] == bv64(-1)
    bad_addr = r.sym_addrs.get("__n2k_bad", nib)
    err_justified = z3.And(
        z3.UGE(bad_addr, nib),
        z3.ULT(bad_addr - nib, n),
        z3.Not(_nib_ok(m0, bad_addr)),
    )
    # Read dst[0] via SymMem.load (O(1)) and build minimal post-call view on dst (no stack stores).
    b0 = r.mem.load(dst, 1)
    m_dst = z3.Store(r.mem.base, dst, b0)
    hi0 = z3.LShR(b0, 4)
    lo0 = b0 & z3.BitVecVal(0xF, 8)
    dec_odd = z3.ZeroExt(56, hi0 & z3.BitVecVal(1, 8))
    dec_leaf = z3.LShR(hi0, 1)
    exp_leaf = z3.If(leaf != bv64(0), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    canonical = z3.And(
        z3.ULE(hi0, z3.BitVecVal(3, 8)),
        z3.Implies(dec_odd == bv64(0), lo0 == z3.BitVecVal(0, 8)),
    )
    dec_len = ((out_len - bv64(1)) << 1) + dec_odd
    ok_post = z3.And(
        r.regs[0] == out_len,
        z3.Implies(
            z3.ULT(q, out_len),
            z3.Select(m_dst, dst + q) == _hp_enc_byte(m0, nib, n, leaf, q),
        ),
        canonical,
        dec_len == n,
        dec_leaf == exp_leaf,
        z3.Implies(z3.ULT(q, n), _hp_dec_nib(m_dst, dst, q) == z3.Select(m0, nib + q)),
    )
    return z3.If(is_err, err_justified, ok_post)


register_spec(ProofSpec(
    name="mako_trie_hp_encode",
    setup=_setup_hp_enc,
    precond=_pre_hp_enc,
    call_handler=_hp_enc_call_handler,
    postcond=_post_hp_enc,
))


# ---------------------------------------------------------------------------
# 5. mako_trie_hp_decode (compositional over mako_trie_key_to_nibbles + reverse bijection)
# ---------------------------------------------------------------------------
def _setup_hp_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[3] << 1, writable=True),
        MemRegion("out_is_leaf", st.regs[1], bv64(1), writable=True),
        MemRegion("src", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_hp_dec(st: SymState) -> z3.BoolRef:
    dst, leaf_p, src, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    return z3.And(
        z3.ULE(slen, _MAX_LEN),
        _disjoint(dst, slen << 1, src, slen),
        _disjoint(dst, slen << 1, leaf_p, bv64(1)),
        _disjoint(leaf_p, bv64(1), src, slen),
    )


def _hp_dec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    """Quantifier-free compositional contract for already-proved mako_trie_key_to_nibbles."""
    if target != "mako_trie_key_to_nibbles":
        raise AssertionError(f"unexpected call target {target} in mako_trie_hp_decode")
    dst_p, src_p, n_len = st.regs[0], st.regs[1], st.regs[2]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    # 1. Prove callee preconditions and caller writable-region bounds.
    pre_ok = z3.And(
        z3.ULE(n_len, _MAX_LEN),
        _disjoint(dst_p, n_len << 1, src_p, n_len),
        z3.ULE(dst_p, dst_p + (n_len << 1)),
        z3.ULE(src_p, src_p + n_len),
    )
    obligations.append((f"callee_k2n_pre_0x{st.pc:x}", z3.Implies(pcond, pre_ok)))
    caller_dst = st.regions[0]
    caller_leaf = st.regions[1]
    in_dst = z3.And(
        z3.UGE(dst_p, caller_dst.base),
        z3.ULE(n_len << 1, caller_dst.length),
        z3.ULE(dst_p - caller_dst.base, caller_dst.length - (n_len << 1)),
    )
    obligations.append((f"callee_k2n_dst_bounds_0x{st.pc:x}", z3.Implies(pcond, in_dst)))

    # 2. Resolve caller's saved stack, out_is_leaf, and optional dst[0] via SymMem.load (O(1)).
    saved_fp = st.mem.load(st.sp, 8)
    saved_lr = st.mem.load(st.sp + bv64(8), 8)
    saved_x19 = st.mem.load(st.sp + bv64(16), 8)
    leaf_byte = st.mem.load(caller_leaf.base, 1)
    dst0_byte = st.mem.load(caller_dst.base, 1)
    m_in = st.mem.base
    m_after = z3.Array(f"k2n_mem_{st.steps}", BV64, BV8)
    # Instantiate callee's proven universal postcondition at the verification probe indices.
    probes = [
        _Q_HP_DEC,
        _Q_HP_DEC - bv64(1),
        (_Q_HP_DEC - bv64(1)) << 1,
        ((_Q_HP_DEC - bv64(1)) << 1) + bv64(1),
    ]
    for k_idx in probes:
        st.path_conds.append(
            z3.Implies(
                z3.ULT(k_idx, n_len << 1),
                z3.Select(m_after, dst_p + k_idx) == _unpack_byte_at(m_in, src_p, k_idx),
            )
        )
    # When odd (dst_p != dst), dst[0] is disjoint from [dst_p, dst_p+2*n_len) -> preserved.
    st.path_conds.append(
        z3.Implies(dst_p != caller_dst.base, z3.Select(m_after, caller_dst.base) == dst0_byte)
    )
    st.mem = (
        SymMem(m_after)
        .store(st.sp, saved_fp, 8)
        .store(st.sp + bv64(8), saved_lr, 8)
        .store(st.sp + bv64(16), saved_x19, 8)
        .store(caller_leaf.base, leaf_byte, 1)
    )
    clobber_caller_saved(st, f"k2n_{st.steps}")
    st.regs[0] = n_len << 1


def _post_hp_dec(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    dst, leaf_p, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    b0 = z3.Select(m0, src)
    hi0 = z3.LShR(b0, 4)
    lo0 = b0 & z3.BitVecVal(0xF, 8)
    is_odd = z3.ZeroExt(56, hi0 & z3.BitVecVal(1, 8))
    valid = z3.And(
        slen != bv64(0),
        z3.ULE(hi0, z3.BitVecVal(3, 8)),
        z3.Implies(is_odd == bv64(0), lo0 == z3.BitVecVal(0, 8)),
    )
    nib_len = ((slen - bv64(1)) << 1) + is_odd
    exp_leaf = z3.LShR(hi0, 1)
    leaf_b = r.mem.load(leaf_p, 1)
    leaf_val = z3.ZeroExt(56, leaf_b)
    # On valid return, r.mem.base is m_after (which holds all decoded nibbles at dst[0..nib_len)).
    m_dst = r.mem.base
    q = _Q_HP_DEC
    re_len = z3.LShR(nib_len, 1) + bv64(1)
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == nib_len,
            leaf_b == exp_leaf,
            z3.Implies(
                z3.ULT(q, nib_len),
                z3.And(
                    z3.Select(m_dst, dst + q) == _hp_dec_nib(m0, src, q),
                    _nib_ok(m_dst, dst + q),
                ),
            ),
            re_len == slen,
            z3.Implies(
                z3.ULT(q, slen),
                _hp_enc_byte(m_dst, dst, nib_len, leaf_val, q) == z3.Select(m0, src + q),
            ),
        ),
        z3.And(
            r.regs[0] == bv64(-1),
            r.mem.eq_mem(e.mem),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_hp_decode",
    setup=_setup_hp_dec,
    precond=_pre_hp_dec,
    call_handler=_hp_dec_call_handler,
    postcond=_post_hp_dec,
))
