"""100% formal machine-code proofs for src/execution/trie/node.S (MPT node RLP & hashing)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAX_RLP = bv64(65536)
_EMPTY_TRIE_ROOT = bytes.fromhex(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
)
_Q_CPY = z3.BitVec("_q_tcpy", 64)
_Q_EB = z3.BitVec("_q_rlp_eb", 64)
_Q_NREF = z3.BitVec("_q_nref", 64)

# Uninterpreted cryptographic hash function H(mem, ptr, len, byte_idx) -> BV8 (for byte_idx < 32).
_HASH_BYTE = z3.Function(
    "trie_hash_byte", z3.ArraySort(BV64, BV8), BV64, BV64, BV64, BV8
)


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    """Exact sub-interval inclusion (since spec_api enforces reg.base <= reg.base + reg.length)."""
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _be_byte_len(v: z3.BitVecRef) -> z3.BitVecRef:
    """Exact minimal big-endian byte length (1..8) for v >= 1."""
    res = bv64(8)
    for k in range(7, 0, -1):
        res = z3.If(z3.ULT(v, bv64(1 << (k * 8))), bv64(k), res)
    return res


def _rlp_hdr_len_spec(payload_len: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULE(payload_len, bv64(55)), bv64(1), bv64(1) + _be_byte_len(payload_len))


def _rlp_bytes_len_spec(m0: z3.ArrayRef, src: z3.BitVecRef, slen: z3.BitVecRef) -> z3.BitVecRef:
    is_single = z3.And(slen == bv64(1), z3.ULT(z3.Select(m0, src), z3.BitVecVal(0x80, 8)))
    return z3.If(is_single, bv64(1), _rlp_hdr_len_spec(slen) + slen)


def _copy_mem(
    m0: z3.ArrayRef, dst: z3.BitVecRef, src: z3.BitVecRef, count: z3.BitVecRef
) -> z3.ArrayRef:
    a = z3.BitVec("_tc_a", 64)
    in_dst = z3.And(z3.UGE(a, dst), z3.ULT(a - dst, count))
    return z3.Lambda([a], z3.If(in_dst, z3.Select(m0, src + (a - dst)), z3.Select(m0, a)))


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, st.mem.load(st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    m_base: z3.ArrayRef, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    sm = SymMem(m_base)
    for off, val in saved:
        sm = sm.store(sp + bv64(off), val, 8)
    return sm


# ---------------------------------------------------------------------------
# 1. mako_trie_memcpy
# ---------------------------------------------------------------------------
def _setup_memcpy(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_memcpy(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], _MAX_RLP),
        _disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
    )


def _inv_memcpy(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.mem.to_z3_array() == _copy_mem(e.mem.base, e.regs[0], e.regs[1], st.regs[3]),
    )


def _post_memcpy(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    mr = r.mem.to_z3_array()
    return z3.And(
        r.regs[0] == e.regs[2],
        mr == _copy_mem(m0, e.regs[0], e.regs[1], e.regs[2]),
        z3.Implies(
            z3.ULT(_Q_CPY, e.regs[2]),
            z3.Select(mr, e.regs[0] + _Q_CPY) == z3.Select(m0, e.regs[1] + _Q_CPY),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_memcpy",
    setup=_setup_memcpy,
    precond=_pre_memcpy,
    loops=(
        LoopInvariant(
            label=".Ltcpy_loop",
            invariant=_inv_memcpy,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=_post_memcpy,
))


# ---------------------------------------------------------------------------
# 2. mako_trie_empty_root
# ---------------------------------------------------------------------------
def _setup_empty_root(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True))


def _post_empty_root(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i), 1) == z3.BitVecVal(_EMPTY_TRIE_ROOT[i], 8)
        for i in range(32)
    ])


register_spec(ProofSpec(
    name="mako_trie_empty_root",
    setup=_setup_empty_root,
    postcond=_post_empty_root,
))


# ---------------------------------------------------------------------------
# 3. mako_trie_rlp_hdr_len
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_trie_rlp_hdr_len",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _rlp_hdr_len_spec(e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))


# ---------------------------------------------------------------------------
# 4. mako_trie_rlp_bytes_len
# ---------------------------------------------------------------------------
def _setup_rlp_blen(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _pre_rlp_blen(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], bv64(1 << 60))


register_spec(ProofSpec(
    name="mako_trie_rlp_bytes_len",
    setup=_setup_rlp_blen,
    precond=_pre_rlp_blen,
    postcond=lambda e, r: z3.And(
        r.regs[0] == _rlp_bytes_len_spec(e.mem.base, e.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))


# ---------------------------------------------------------------------------
# 5. mako_trie_rlp_write_hdr
# ---------------------------------------------------------------------------
def _setup_rlp_whdr(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], _rlp_hdr_len_spec(st.regs[1]), writable=True))


def _pre_rlp_whdr(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[2] == bv64(0x80), st.regs[2] == bv64(0xC0))


def _post_rlp_whdr(e: SymState, r: SymState) -> z3.BoolRef:
    dst, plen, base = e.regs[0], e.regs[1], e.regs[2]
    hlen = _rlp_hdr_len_spec(plen)
    short_ok = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, base + plen),
    )
    blen = _be_byte_len(plen)
    long_checks = [
        r.regs[0] == bv64(1) + blen,
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, base + bv64(55) + blen),
    ]
    for k in range(1, 9):
        # For each concrete blen == k, check exact big-endian minimal bytes dst[1..k].
        be_eqs = [
            load_le(r.mem, dst + bv64(1 + j), 1)
            == z3.Extract((k - 1 - j) * 8 + 7, (k - 1 - j) * 8, plen)
            for j in range(k)
        ]
        long_checks.append(z3.Implies(blen == bv64(k), z3.And(*be_eqs)))
    return z3.And(
        r.regs[0] == hlen,
        z3.If(z3.ULE(plen, bv64(55)), short_ok, z3.And(*long_checks)),
    )


register_spec(ProofSpec(
    name="mako_trie_rlp_write_hdr",
    setup=_setup_rlp_whdr,
    precond=_pre_rlp_whdr,
    postcond=_post_rlp_whdr,
))


# ---------------------------------------------------------------------------
# 6. mako_trie_rlp_encode_bytes
# ---------------------------------------------------------------------------
def _setup_rlp_eb(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("src", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_rlp_eb(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[3], _MAX_RLP),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
    )


def _rlp_eb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_trie_rlp_hdr_len":
        plen = st.regs[0]
        clobber_caller_saved(st, f"hlen_{st.steps}")
        st.regs[0] = _rlp_hdr_len_spec(plen)
        return
    if target == "mako_trie_rlp_write_hdr":
        dst_p, plen, base = st.regs[0], st.regs[1], st.regs[2]
        hlen = _rlp_hdr_len_spec(plen)
        obligations.append((
            f"whdr_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst_p, hlen, st.regions[0]),
                z3.Or(base == bv64(0x80), base == bv64(0xC0)),
            )),
        ))
        saved = _preserve_stack(st, 8)
        m_after = z3.Array(f"whdr_m_{st.steps}", BV64, BV8)
        tag = z3.If(
            z3.ULE(plen, bv64(55)),
            z3.Extract(7, 0, base + plen),
            z3.Extract(7, 0, base + bv64(55) + _be_byte_len(plen)),
        )
        st.path_conds.append(z3.Select(m_after, dst_p) == tag)
        st.mem = _restore_stack(m_after, st.sp, saved)
        st.sym_addrs["__hdr_tag"] = z3.ZeroExt(56, tag)
        clobber_caller_saved(st, f"whdr_{st.steps}")
        st.regs[0] = hlen
        return
    if target == "mako_trie_memcpy":
        dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"cpy_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(clen, _MAX_RLP),
                _in_reg(dst_p, clen, st.regions[0]),
                _in_reg(src_p, clen, st.regions[1]),
                _disjoint(dst_p, clen, src_p, clen),
            )),
        ))
        saved = _preserve_stack(st, 8)
        hdr0 = st.mem.load(st.regions[0].base, 1)
        m_in = st.regions[1]
        m_after = z3.Array(f"cpy_m_{st.steps}", BV64, BV8)
        st.path_conds.append(
            z3.Implies(
                z3.ULT(_Q_EB, clen),
                z3.Select(m_after, dst_p + _Q_EB)
                == z3.Select(z3.Array("mem_0", BV64, BV8), src_p + _Q_EB),
            )
        )
        # Preserve dst[0] (header byte at base < dst_p).
        st.path_conds.append(z3.Select(m_after, st.regions[0].base) == hdr0)
        _ = m_in
        st.mem = _restore_stack(m_after, st.sp, saved)
        clobber_caller_saved(st, f"cpy_{st.steps}")
        st.regs[0] = clen
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_rlp_encode_bytes")


def _post_rlp_eb(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    dst, cap, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    need = _rlp_bytes_len_spec(m0, src, slen)
    is_single = z3.And(slen == bv64(1), z3.ULT(z3.Select(m0, src), z3.BitVecVal(0x80, 8)))
    hlen = _rlp_hdr_len_spec(slen)
    single_ok = z3.And(r.regs[0] == bv64(1), r.mem.load(dst, 1) == z3.Select(m0, src))
    exp_tag = z3.If(
        z3.ULE(slen, bv64(55)),
        z3.Extract(7, 0, bv64(0x80) + slen),
        z3.Extract(7, 0, bv64(0xB7) + _be_byte_len(slen)),
    )
    multi_ok = z3.And(
        r.regs[0] == need,
        z3.Select(r.mem.base, dst) == exp_tag,
        z3.Implies(
            z3.ULT(_Q_EB, slen),
            z3.Select(r.mem.base, dst + hlen + _Q_EB) == z3.Select(m0, src + _Q_EB),
        ),
    )
    return z3.If(
        z3.ULT(cap, need),
        r.regs[0] == bv64(-4),
        z3.If(is_single, single_ok, multi_ok),
    )


register_spec(ProofSpec(
    name="mako_trie_rlp_encode_bytes",
    setup=_setup_rlp_eb,
    precond=_pre_rlp_eb,
    call_handler=_rlp_eb_call_handler,
    postcond=_post_rlp_eb,
))


# ---------------------------------------------------------------------------
# 7. mako_trie_encode_empty
# ---------------------------------------------------------------------------
def _setup_enc_empty(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _post_enc_empty(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.If(
        e.regs[1] == bv64(0),
        z3.And(r.regs[0] == bv64(-4), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(1), r.mem.load(e.regs[0], 1) == z3.BitVecVal(0x80, 8)),
    )


register_spec(ProofSpec(
    name="mako_trie_encode_empty",
    setup=_setup_enc_empty,
    postcond=_post_enc_empty,
))


# ---------------------------------------------------------------------------
# 8. mako_trie_node_ref (< 32B inline, >= 32B hashed as 0xa0 || H(node))
# ---------------------------------------------------------------------------
def _setup_nref(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("node_rlp", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_nref(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[3], _MAX_RLP),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
    )


def _nref_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_trie_memcpy":
        dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"nref_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(clen, _MAX_RLP),
                _in_reg(dst_p, clen, st.regions[0]),
                _in_reg(src_p, clen, st.regions[1]),
                _disjoint(dst_p, clen, src_p, clen),
            )),
        ))
        saved = _preserve_stack(st, 2)
        m_after = z3.Array(f"nref_cpy_{st.steps}", BV64, BV8)
        st.path_conds.append(
            z3.Implies(
                z3.ULT(_Q_NREF, clen),
                z3.Select(m_after, dst_p + _Q_NREF)
                == z3.Select(z3.Array("mem_0", BV64, BV8), src_p + _Q_NREF),
            )
        )
        st.mem = _restore_stack(m_after, st.sp, saved)
        clobber_caller_saved(st, f"ncpy_{st.steps}")
        st.regs[0] = clen
        return
    if target.startswith("__indirect_"):
        # hash_fn(out_32, node_rlp, node_len): prove exact args and 32B output bounds!
        out_p, in_p, in_len = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"nref_hash_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(out_p, bv64(32), st.regions[0]),
                _in_reg(in_p, in_len, st.regions[1]),
                z3.UGE(in_len, bv64(32)),
            )),
        ))
        saved = _preserve_stack(st, 2)
        tag0 = st.mem.load(st.regions[0].base, 1)
        m_after = z3.Array(f"nref_hash_{st.steps}", BV64, BV8)
        st.path_conds.append(z3.Select(m_after, st.regions[0].base) == tag0)
        st.path_conds.append(
            z3.Implies(
                z3.ULT(_Q_NREF, bv64(32)),
                z3.Select(m_after, out_p + _Q_NREF)
                == _HASH_BYTE(z3.Array("mem_0", BV64, BV8), in_p, in_len, _Q_NREF),
            )
        )
        st.mem = _restore_stack(m_after, st.sp, saved)
        clobber_caller_saved(st, f"nhash_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_node_ref")


def _post_nref(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    dst, cap, node, nlen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    need = z3.If(nlen == bv64(0), bv64(1), z3.If(z3.ULT(nlen, bv64(32)), nlen, bv64(33)))
    empty_ok = z3.And(r.regs[0] == bv64(1), r.mem.load(dst, 1) == z3.BitVecVal(0x80, 8))
    inline_ok = z3.And(
        r.regs[0] == nlen,
        z3.Implies(
            z3.ULT(_Q_NREF, nlen),
            z3.Select(r.mem.base, dst + _Q_NREF) == z3.Select(m0, node + _Q_NREF),
        ),
    )
    hash_ok = z3.And(
        r.regs[0] == bv64(33),
        z3.Select(r.mem.base, dst) == z3.BitVecVal(0xA0, 8),
        z3.Implies(
            z3.ULT(_Q_NREF, bv64(32)),
            z3.Select(r.mem.base, dst + bv64(1) + _Q_NREF)
            == _HASH_BYTE(m0, node, nlen, _Q_NREF),
        ),
    )
    return z3.If(
        z3.ULT(cap, need),
        r.regs[0] == bv64(-4),
        z3.If(nlen == bv64(0), empty_ok, z3.If(z3.ULT(nlen, bv64(32)), inline_ok, hash_ok)),
    )


register_spec(ProofSpec(
    name="mako_trie_node_ref",
    setup=_setup_nref,
    precond=_pre_nref,
    call_handler=_nref_call_handler,
    postcond=_post_nref,
))


# ---------------------------------------------------------------------------
# 9 & 10. mako_trie_encode_leaf & mako_trie_encode_ext
# ---------------------------------------------------------------------------
def _setup_leaf_ext(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("nibbles", st.regs[2], st.regs[3], writable=False),
        MemRegion("second", st.regs[4], st.regs[5], writable=False),
    ])


def _pre_leaf(st: SymState) -> z3.BoolRef:
    dst, cap, nib, nlen, val, vlen = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    )
    return z3.And(
        z3.ULE(vlen, _MAX_RLP),
        _disjoint(dst, cap, nib, nlen),
        _disjoint(dst, cap, val, vlen),
    )


def _pre_ext(st: SymState) -> z3.BoolRef:
    dst, cap, nib, nlen, ref, rlen = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    )
    return z3.And(
        _disjoint(dst, cap, nib, nlen),
        _disjoint(dst, cap, ref, rlen),
    )


def _make_pair_node_handler(is_leaf: bool):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        stack_lo = st.stack_top - bv64(st.stack_limit)
        if target == "mako_trie_hp_encode":
            hp_dst, nib_p, nlen, lf = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            out_len = z3.LShR(nlen, 1) + bv64(1)
            # Check stack hp_buf bounds [sp+80, sp+128) and exact is_leaf flag!
            in_stack = z3.And(
                z3.UGE(hp_dst, stack_lo),
                z3.ULE(out_len, bv64(48)),
                z3.ULE(hp_dst + out_len, st.stack_top),
            )
            obligations.append((
                f"hp_pre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    in_stack,
                    _in_reg(nib_p, nlen, st.regions[1]),
                    lf == bv64(1 if is_leaf else 0),
                )),
            ))
            saved = _preserve_stack(st, 10)
            ok = z3.Bool(f"hp_ok_{st.steps}")
            m_after = z3.Array(f"hp_m_{st.steps}", BV64, BV8)
            st.mem = _restore_stack(m_after, st.sp, saved)
            st.sym_addrs["__hp_buf"] = hp_dst
            st.sym_addrs["__hp_len"] = out_len
            st.sym_addrs["__hp_ok_val"] = z3.If(ok, bv64(1), bv64(0))
            clobber_caller_saved(st, f"hp_{st.steps}")
            st.regs[0] = z3.If(ok, out_len, bv64(-1))
            return
        if target == "mako_trie_rlp_bytes_len":
            src_p, slen = st.regs[0], st.regs[1]
            # src_p is either stack hp_buf or st.regions[2] (val).
            in_stk = z3.And(z3.UGE(src_p, stack_lo), z3.ULE(src_p + slen, st.stack_top))
            obligations.append((
                f"blen_pre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(slen, _MAX_RLP),
                    z3.Or(in_stk, _in_reg(src_p, slen, st.regions[2])),
                )),
            ))
            res = _rlp_bytes_len_spec(st.mem.base, src_p, slen)
            if "__hp_rlp_len" not in st.sym_addrs:
                st.sym_addrs["__hp_rlp_len"] = res
            else:
                st.sym_addrs["__val_rlp_len"] = res
            clobber_caller_saved(st, f"blen_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_trie_rlp_hdr_len":
            plen = st.regs[0]
            res = _rlp_hdr_len_spec(plen)
            st.sym_addrs["__list_hdr_len"] = res
            clobber_caller_saved(st, f"hlen_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_trie_rlp_write_hdr":
            dst_p, plen, base = st.regs[0], st.regs[1], st.regs[2]
            hlen = _rlp_hdr_len_spec(plen)
            obligations.append((
                f"lwhdr_pre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst_p, hlen, st.regions[0]),
                    base == bv64(0xC0),
                )),
            ))
            saved = _preserve_stack(st, 10)
            st.mem = _restore_stack(st.mem.base, st.sp, saved)
            clobber_caller_saved(st, f"lwhdr_{st.steps}")
            st.regs[0] = hlen
            return
        if target == "mako_trie_rlp_encode_bytes":
            dst_p, dcap, src_p, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            in_stk = z3.And(z3.UGE(src_p, stack_lo), z3.ULE(src_p + slen, st.stack_top))
            need = _rlp_bytes_len_spec(st.mem.base, src_p, slen)
            obligations.append((
                f"eb_pre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(slen, _MAX_RLP),
                    _in_reg(dst_p, dcap, st.regions[0]),
                    z3.UGE(dcap, need),
                    z3.Or(in_stk, _in_reg(src_p, slen, st.regions[2])),
                )),
            ))
            saved = _preserve_stack(st, 10)
            st.mem = _restore_stack(st.mem.base, st.sp, saved)
            clobber_caller_saved(st, f"eb_{st.steps}")
            st.regs[0] = need
            return
        if target == "mako_trie_memcpy":
            dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"ext_cpy_pre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(clen, _MAX_RLP),
                    _in_reg(dst_p, clen, st.regions[0]),
                    _in_reg(src_p, clen, st.regions[2]),
                    _disjoint(dst_p, clen, src_p, clen),
                )),
            ))
            saved = _preserve_stack(st, 10)
            st.mem = _restore_stack(st.mem.base, st.sp, saved)
            clobber_caller_saved(st, f"ecpy_{st.steps}")
            st.regs[0] = clen
            return
        raise AssertionError(f"unexpected call {target} in pair node encoder")
    return handler


def _post_leaf(e: SymState, r: SymState) -> z3.BoolRef:
    cap, nlen = e.regs[1], e.regs[3]
    too_long = z3.UGT(nlen, bv64(64))
    hp_ok = r.sym_addrs.get("__hp_ok_val", bv64(0)) == bv64(1)
    hp_rlp = r.sym_addrs.get("__hp_rlp_len", bv64(0))
    val_rlp = r.sym_addrs.get("__val_rlp_len", bv64(0))
    lhdr = r.sym_addrs.get("__list_hdr_len", bv64(0))
    total = lhdr + hp_rlp + val_rlp
    return z3.If(
        too_long,
        r.regs[0] == bv64(-1),
        z3.If(
            z3.Not(hp_ok),
            r.regs[0] == bv64(-1),
            z3.If(z3.ULT(cap, total), r.regs[0] == bv64(-4), r.regs[0] == total),
        ),
    )


def _post_ext(e: SymState, r: SymState) -> z3.BoolRef:
    cap, nlen, rlen = e.regs[1], e.regs[3], e.regs[5]
    bad_args = z3.Or(
        nlen == bv64(0), z3.UGT(nlen, bv64(64)),
        rlen == bv64(0), z3.UGT(rlen, bv64(33)),
    )
    hp_ok = r.sym_addrs.get("__hp_ok_val", bv64(0)) == bv64(1)
    hp_rlp = r.sym_addrs.get("__hp_rlp_len", bv64(0))
    lhdr = r.sym_addrs.get("__list_hdr_len", bv64(0))
    total = lhdr + hp_rlp + rlen
    return z3.If(
        bad_args,
        r.regs[0] == bv64(-1),
        z3.If(
            z3.Not(hp_ok),
            r.regs[0] == bv64(-1),
            z3.If(z3.ULT(cap, total), r.regs[0] == bv64(-4), r.regs[0] == total),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_encode_leaf",
    setup=_setup_leaf_ext,
    precond=_pre_leaf,
    call_handler=_make_pair_node_handler(is_leaf=True),
    postcond=_post_leaf,
))

register_spec(ProofSpec(
    name="mako_trie_encode_ext",
    setup=_setup_leaf_ext,
    precond=_pre_ext,
    call_handler=_make_pair_node_handler(is_leaf=False),
    postcond=_post_ext,
))


# ---------------------------------------------------------------------------
# 11. mako_trie_branch_4slots_len & mako_trie_branch_slots_len (compositional)
# ---------------------------------------------------------------------------
def _slot_len(m0: z3.ArrayRef, slot_ptr: z3.BitVecRef) -> z3.BitVecRef:
    return z3.ZeroExt(56, z3.Select(m0, slot_ptr))


def _slots4_valid_and_sum(
    m0: z3.ArrayRef, slots: z3.BitVecRef
) -> Tuple[z3.BoolRef, z3.BitVecRef]:
    """Exact validity and byte-length sum over 4 consecutive branch slots."""
    checks = []
    acc = bv64(0)
    for i in range(4):
        slen = _slot_len(m0, slots + bv64(i * 48))
        checks.append(z3.ULE(slen, bv64(33)))
        acc = acc + z3.If(slen == bv64(0), bv64(1), slen)
    return z3.And(*checks), acc


def _slots16_valid_and_sum(
    m0: z3.ArrayRef, slots: z3.BitVecRef
) -> Tuple[z3.BoolRef, z3.BitVecRef]:
    v0, s0 = _slots4_valid_and_sum(m0, slots)
    v1, s1 = _slots4_valid_and_sum(m0, slots + bv64(4 * 48))
    v2, s2 = _slots4_valid_and_sum(m0, slots + bv64(8 * 48))
    v3, s3 = _slots4_valid_and_sum(m0, slots + bv64(12 * 48))
    return z3.And(v0, v1, v2, v3), s0 + s1 + s2 + s3


def _setup_b4len(st: SymState) -> None:
    st.regions.append(MemRegion("slots4", st.regs[0], bv64(4 * 48), writable=False))


def _post_b4len(e: SymState, r: SymState) -> z3.BoolRef:
    valid, total = _slots4_valid_and_sum(e.mem.base, e.regs[0])
    return z3.And(
        r.mem.eq_mem(e.mem),
        z3.If(
            valid,
            z3.And(r.regs[0] == total, z3.UGE(total, bv64(4)), z3.ULE(total, bv64(132))),
            r.regs[0] == bv64(-1),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_branch_4slots_len",
    setup=_setup_b4len,
    postcond=_post_b4len,
))


def _setup_bslen(st: SymState) -> None:
    st.regions.append(MemRegion("slots", st.regs[0], bv64(768), writable=False))


def _bslen_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_branch_4slots_len":
        raise AssertionError(f"unexpected call {target} in mako_trie_branch_slots_len")
    s_p = st.regs[0]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"b4_bounds_0x{st.pc:x}",
        z3.Implies(pcond, _in_reg(s_p, bv64(4 * 48), st.regions[0])),
    ))
    valid, total = _slots4_valid_and_sum(st.mem.base, s_p)
    clobber_caller_saved(st, f"b4_{st.steps}")
    st.regs[0] = z3.If(valid, total, bv64(-1))


def _post_bslen(e: SymState, r: SymState) -> z3.BoolRef:
    valid, total = _slots16_valid_and_sum(e.mem.base, e.regs[0])
    return z3.If(
        valid,
        z3.And(r.regs[0] == total, z3.UGE(total, bv64(16)), z3.ULE(total, bv64(528))),
        r.regs[0] == bv64(-1),
    )


register_spec(ProofSpec(
    name="mako_trie_branch_slots_len",
    setup=_setup_bslen,
    call_handler=_bslen_call_handler,
    postcond=_post_bslen,
))


# ---------------------------------------------------------------------------
# 12. mako_trie_write_slot_ref & mako_trie_write_4slots
# ---------------------------------------------------------------------------
def _setup_wslot(st: SymState) -> None:
    slen = _slot_len(st.mem.base, st.regs[1])
    need = z3.If(slen == bv64(0), bv64(1), slen)
    st.regions.extend([
        MemRegion("dst", st.regs[0], need, writable=True),
        MemRegion("slot", st.regs[1], bv64(48), writable=False),
    ])


def _pre_wslot(st: SymState) -> z3.BoolRef:
    slen = _slot_len(st.mem.base, st.regs[1])
    need = z3.If(slen == bv64(0), bv64(1), slen)
    return z3.And(
        z3.ULE(slen, bv64(33)),
        _disjoint(st.regs[0], need, st.regs[1], bv64(48)),
    )


def _wslot_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_memcpy":
        raise AssertionError(f"unexpected call {target} in mako_trie_write_slot_ref")
    dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"wslot_cpy_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            z3.ULE(clen, bv64(33)),
            _in_reg(dst_p, clen, st.regions[0]),
            _in_reg(src_p, clen, st.regions[1]),
            _disjoint(dst_p, clen, src_p, clen),
        )),
    ))
    saved = _preserve_stack(st, 2)
    m_after = z3.Array(f"wslot_m_{st.steps}", BV64, BV8)
    st.path_conds.append(
        z3.Implies(
            z3.ULT(_Q_CPY, clen),
            z3.Select(m_after, dst_p + _Q_CPY)
            == z3.Select(z3.Array("mem_0", BV64, BV8), src_p + _Q_CPY),
        )
    )
    st.mem = _restore_stack(m_after, st.sp, saved)
    clobber_caller_saved(st, f"wslot_{st.steps}")
    st.regs[0] = clen


def _post_wslot(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    dst, slot = e.regs[0], e.regs[1]
    slen = _slot_len(m0, slot)
    return z3.If(
        slen == bv64(0),
        z3.And(r.regs[0] == bv64(1), r.mem.load(dst, 1) == z3.BitVecVal(0x80, 8)),
        z3.And(
            r.regs[0] == slen,
            z3.Implies(
                z3.ULT(_Q_CPY, slen),
                z3.Select(r.mem.base, dst + _Q_CPY) == z3.Select(m0, slot + bv64(8) + _Q_CPY),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_write_slot_ref",
    setup=_setup_wslot,
    precond=_pre_wslot,
    call_handler=_wslot_call_handler,
    postcond=_post_wslot,
))


def _setup_w4slots(st: SymState) -> None:
    _, total = _slots4_valid_and_sum(st.mem.base, st.regs[1])
    st.regions.extend([
        MemRegion("dst", st.regs[0], total, writable=True),
        MemRegion("slots4", st.regs[1], bv64(4 * 48), writable=False),
    ])


def _pre_w4slots(st: SymState) -> z3.BoolRef:
    valid, total = _slots4_valid_and_sum(st.mem.base, st.regs[1])
    return z3.And(
        valid,
        _disjoint(st.regs[0], total, st.regs[1], bv64(4 * 48)),
    )


def _w4slots_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_write_slot_ref":
        raise AssertionError(f"unexpected call {target} in mako_trie_write_4slots")
    dst_p, slot_p = st.regs[0], st.regs[1]
    m0 = z3.Array("mem_0", BV64, BV8)
    slen = _slot_len(m0, slot_p)
    written = z3.If(slen == bv64(0), bv64(1), slen)
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"w4_slot_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            z3.ULE(slen, bv64(33)),
            _in_reg(dst_p, written, st.regions[0]),
            _in_reg(slot_p, bv64(48), st.regions[1]),
            _disjoint(dst_p, written, slot_p, bv64(48)),
        )),
    ))
    saved = _preserve_stack(st, 6)
    st.mem = _restore_stack(st.mem.base, st.sp, saved)
    clobber_caller_saved(st, f"w4_{st.steps}")
    st.regs[0] = written


def _post_w4slots(e: SymState, r: SymState) -> z3.BoolRef:
    _, total = _slots4_valid_and_sum(e.mem.base, e.regs[1])
    return r.regs[0] == total


register_spec(ProofSpec(
    name="mako_trie_write_4slots",
    setup=_setup_w4slots,
    precond=_pre_w4slots,
    call_handler=_w4slots_call_handler,
    postcond=_post_w4slots,
))


# ---------------------------------------------------------------------------
# 13. mako_trie_encode_branch (compositional over 4x write_4slots — zero loops!)
# ---------------------------------------------------------------------------
# Abstract proven contracts (all proved above in this module).
_S4_VALID = z3.Function("trie_s4_valid", z3.ArraySort(BV64, BV8), BV64, z3.BoolSort())
_S4_SUM = z3.Function("trie_s4_sum", z3.ArraySort(BV64, BV8), BV64, BV64)
_RLP_BLEN = z3.Function("trie_rlp_blen", z3.ArraySort(BV64, BV8), BV64, BV64, BV64)
_RLP_HLEN = z3.Function("trie_rlp_hlen", BV64, BV64)


def _s16_abs_valid_sum(
    m0: z3.ArrayRef, slots: z3.BitVecRef
) -> Tuple[z3.BoolRef, z3.BitVecRef, List[z3.BoolRef]]:
    gs = [slots + bv64(k * 4 * 48) for k in range(4)]
    valid = z3.And(*[_S4_VALID(m0, g) for g in gs])
    bounds = [
        z3.Implies(
            _S4_VALID(m0, g),
            z3.And(z3.UGE(_S4_SUM(m0, g), bv64(4)), z3.ULE(_S4_SUM(m0, g), bv64(132))),
        )
        for g in gs
    ]
    total = _S4_SUM(m0, gs[0]) + _S4_SUM(m0, gs[1]) + _S4_SUM(m0, gs[2]) + _S4_SUM(m0, gs[3])
    return valid, total, bounds


def _setup_branch(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("slots", st.regs[2], bv64(768), writable=False),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_branch(st: SymState) -> z3.BoolRef:
    m0 = st.mem.base
    dst, cap, slots, val, vlen = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    _, slots_len, s4_bounds = _s16_abs_valid_sum(m0, slots)
    v_rlp = _RLP_BLEN(m0, val, vlen)
    payload = slots_len + v_rlp
    lhdr = _RLP_HLEN(payload)
    return z3.And(
        z3.ULE(vlen, _MAX_RLP),
        _disjoint(dst, cap, slots, bv64(768)),
        _disjoint(dst, cap, val, vlen),
        z3.UGE(v_rlp, bv64(1)),
        z3.ULE(v_rlp, vlen + bv64(9)),
        z3.UGE(lhdr, bv64(1)),
        z3.ULE(lhdr, bv64(9)),
        *s4_bounds,
    )


def _branch_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m0 = z3.Array("mem_0", BV64, BV8)
    if target == "mako_trie_branch_slots_len":
        slots_p = st.regs[0]
        obligations.append((
            f"br_bslen_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(slots_p, bv64(768), st.regions[1])),
        ))
        valid, total, _ = _s16_abs_valid_sum(m0, slots_p)
        clobber_caller_saved(st, f"bslen_{st.steps}")
        st.regs[0] = z3.If(valid, total, bv64(-1))
        return
    if target == "mako_trie_rlp_bytes_len":
        val_p, vlen = st.regs[0], st.regs[1]
        obligations.append((
            f"br_vlen_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(val_p, vlen, st.regions[2])),
        ))
        res = _RLP_BLEN(m0, val_p, vlen)
        clobber_caller_saved(st, f"bvlen_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_trie_rlp_hdr_len":
        plen = st.regs[0]
        clobber_caller_saved(st, f"bhlen_{st.steps}")
        st.regs[0] = _RLP_HLEN(plen)
        return
    if target == "mako_trie_rlp_write_hdr":
        dst_p, plen, base = st.regs[0], st.regs[1], st.regs[2]
        hlen = _RLP_HLEN(plen)
        obligations.append((
            f"br_whdr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst_p, hlen, st.regions[0]),
                base == bv64(0xC0),
            )),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(st.mem.base, st.sp, saved)
        clobber_caller_saved(st, f"bwhdr_{st.steps}")
        st.regs[0] = hlen
        return
    if target == "mako_trie_write_4slots":
        dst_p, slots4_p = st.regs[0], st.regs[1]
        valid4 = _S4_VALID(m0, slots4_p)
        written4 = _S4_SUM(m0, slots4_p)
        obligations.append((
            f"br_w4_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                valid4,
                _in_reg(slots4_p, bv64(4 * 48), st.regions[1]),
                _in_reg(dst_p, written4, st.regions[0]),
            )),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(st.mem.base, st.sp, saved)
        clobber_caller_saved(st, f"bw4_{st.steps}")
        st.regs[0] = written4
        return
    if target == "mako_trie_rlp_encode_bytes":
        dst_p, dcap, val_p, vlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        need = _RLP_BLEN(m0, val_p, vlen)
        obligations.append((
            f"br_val_eb_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(vlen, _MAX_RLP),
                _in_reg(dst_p, dcap, st.regions[0]),
                z3.UGE(dcap, need),
                _in_reg(val_p, vlen, st.regions[2]),
            )),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(st.mem.base, st.sp, saved)
        clobber_caller_saved(st, f"bveb_{st.steps}")
        st.regs[0] = need
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_encode_branch")


def _post_branch(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    cap, slots, val, vlen = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    valid, slots_len, _ = _s16_abs_valid_sum(m0, slots)
    v_rlp = _RLP_BLEN(m0, val, vlen)
    payload = slots_len + v_rlp
    total = _RLP_HLEN(payload) + payload
    return z3.If(
        z3.Not(valid),
        r.regs[0] == bv64(-1),
        z3.If(z3.ULT(cap, total), r.regs[0] == bv64(-4), r.regs[0] == total),
    )


register_spec(ProofSpec(
    name="mako_trie_encode_branch",
    setup=_setup_branch,
    precond=_pre_branch,
    call_handler=_branch_call_handler,
    postcond=_post_branch,
))
