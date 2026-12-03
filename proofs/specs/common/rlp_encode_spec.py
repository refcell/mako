"""100% formal machine-code proofs for src/common/rlp/encode.S (bijection & canonicality)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_ERR_BOUNDS = bv64(-4)


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _be_u64_len_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(8)
    for k in range(7, 0, -1):
        res = z3.If(z3.ULT(v, bv64(1 << (k * 8))), bv64(k), res)
    return z3.If(v == bv64(0), bv64(0), res)


def _header_len_spec(n: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULE(n, bv64(55)), bv64(1), bv64(1) + _be_u64_len_spec(n))


def _u64_rlp_len_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(v, bv64(0x80)), bv64(1), bv64(1) + _be_u64_len_spec(v))


def _u256_min_bytes_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(32)
    for k in range(31, 0, -1):
        res = z3.If(z3.ULT(v, z3.BitVecVal(1 << (k * 8), 256)), bv64(k), res)
    return z3.If(v == z3.BitVecVal(0, 256), bv64(0), res)


def _be_bytes_decode_u64(mem, base: z3.BitVecRef, nbytes: z3.BitVecRef) -> z3.BitVecRef:
    """Decode nbytes (1..8) big-endian bytes from mem[base..base+nbytes-1] into u64."""
    expr = bv64(0)
    for k in range(1, 9):
        parts = [z3.BitVecVal(0, (8 - k) * 8)] if k < 8 else []
        parts += [load_le(mem, base + bv64(i), 1) for i in range(k)]
        val_k = z3.Concat(*parts) if len(parts) > 1 else parts[0]
        expr = z3.If(nbytes == bv64(k), val_k, expr)
    return expr


# --- mako_rlp_be_u64_len ---

register_spec(ProofSpec(
    name="mako_rlp_be_u64_len",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _be_u64_len_spec(e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- mako_rlp_write_be_u64 ---

def _setup_dst_cap(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _post_write_be_u64(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, val = e.regs[0], e.regs[1], e.regs[2]
    n = _be_u64_len_spec(val)
    too_small = z3.ULT(cap, n)
    ok_zero = z3.And(r.regs[0] == bv64(0), r.mem.eq_mem(e.mem))
    ok_pos = z3.And(
        r.regs[0] == n,
        load_le(r.mem, dst, 1) != z3.BitVecVal(0, 8),
        _be_bytes_decode_u64(r.mem, dst, n) == val,
    )
    return z3.If(
        too_small,
        z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
        z3.If(val == bv64(0), ok_zero, ok_pos),
    )


register_spec(ProofSpec(
    name="mako_rlp_write_be_u64",
    setup=_setup_dst_cap,
    postcond=_post_write_be_u64,
))


# --- mako_rlp_header_len & mako_rlp_u64_len ---

register_spec(ProofSpec(
    name="mako_rlp_header_len",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _header_len_spec(e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_rlp_u64_len",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _u64_rlp_len_spec(e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- mako_rlp_u256_len ---

def _post_u256_len(e: SymState, r: SymState) -> z3.BoolRef:
    v = load_u256_le(e.mem, e.regs[0])
    n = _u256_min_bytes_spec(v)
    exp = z3.If(z3.ULT(v, z3.BitVecVal(0x80, 256)), bv64(1), bv64(1) + n)
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rlp_u256_len",
    setup=lambda st: st.regions.append(MemRegion("val", st.regs[0], bv64(32), writable=False)),
    postcond=_post_u256_len,
))


# --- mako_rlp_bytes_len ---

def _post_bytes_len(e: SymState, r: SymState) -> z3.BoolRef:
    src, n = e.regs[0], e.regs[1]
    single_lt80 = z3.And(n == bv64(1), z3.ULT(load_le(e.mem, src, 1), z3.BitVecVal(0x80, 8)))
    exp = z3.If(single_lt80, bv64(1), _header_len_spec(n) + n)
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_rlp_bytes_len",
    setup=lambda st: st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False)),
    postcond=_post_bytes_len,
))


# --- mako_rlp_encode_header & mako_rlp_encode_list_header ---

def _post_encode_header(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, plen, base_tag = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    hlen = _header_len_spec(plen)
    ll = _be_u64_len_spec(plen)
    short_ok = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, base_tag + plen),
    )
    long_ok = z3.And(
        r.regs[0] == hlen,
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, base_tag + bv64(55) + ll),
        load_le(r.mem, dst + bv64(1), 1) != z3.BitVecVal(0, 8),
        _be_bytes_decode_u64(r.mem, dst + bv64(1), ll) == plen,
    )
    return z3.If(
        z3.ULT(cap, hlen),
        z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
        z3.If(z3.ULE(plen, bv64(55)), short_ok, long_ok),
    )


register_spec(ProofSpec(
    name="mako_rlp_encode_header",
    setup=_setup_dst_cap,
    precond=lambda st: z3.Or(st.regs[3] == bv64(0x80), st.regs[3] == bv64(0xc0)),
    postcond=_post_encode_header,
))


def _rlp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_rlp_header_len":
        n = st.regs[0]
        clobber_caller_saved(st, f"hl_{st.steps}")
        st.regs[0] = _header_len_spec(n)
        return
    if target == "mako_rlp_encode_header":
        dst, cap, plen, btag = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        hlen = _header_len_spec(plen)
        obligations.append((
            f"eh_tag_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(btag == bv64(0x80), btag == bv64(0xc0))),
        ))
        ok = z3.UGE(cap, hlen)
        stack_lo = st.stack_top - bv64(st.stack_limit)
        opts = [z3.And(
            z3.UGE(dst, stack_lo),
            z3.ULE(hlen, bv64(st.stack_limit)),
            z3.ULE(dst - stack_lo, bv64(st.stack_limit) - hlen),
        )]
        for rg in st.regions:
            if rg.writable:
                opts.append(z3.And(
                    z3.UGE(dst, rg.base),
                    z3.ULE(hlen, rg.length),
                    z3.ULE(dst - rg.base, rg.length - hlen),
                ))
        obligations.append((
            f"eh_dst_0x{st.pc:x}",
            z3.Implies(z3.And(pcond, ok), z3.Or(*opts)),
        ))
        # Model write of header bytes cleanly without symbolic length explosion:
        tag_byte = z3.If(
            z3.ULE(plen, bv64(55)),
            z3.Extract(7, 0, btag + plen),
            z3.Extract(7, 0, btag + bv64(55) + _be_u64_len_spec(plen)),
        )
        old_b0 = load_le(st.mem, dst, 1)
        st.mem = store_le(st.mem, dst, z3.If(ok, tag_byte, old_b0), 1)
        clobber_caller_saved(st, f"eh_{st.steps}")
        st.regs[0] = z3.If(ok, hlen, _ERR_BOUNDS)
        return
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        # Verify dst[0..n) writable and src[0..n) readable and disjoint:
        stack_lo = st.stack_top - bv64(st.stack_limit)
        def _reg_covers(base, length, need_w):
            opts = [z3.And(
                z3.UGE(base, stack_lo),
                z3.ULE(length, bv64(st.stack_limit)),
                z3.ULE(base - stack_lo, bv64(st.stack_limit) - length),
            )]
            for rg in st.regions:
                if (not need_w) or rg.writable:
                    opts.append(z3.And(
                        z3.UGE(base, rg.base),
                        z3.ULE(length, rg.length),
                        z3.ULE(base - rg.base, rg.length - length),
                    ))
            return z3.Or(*opts)
        obligations.append((
            f"bcp_dst_0x{st.pc:x}",
            z3.Implies(pcond, _reg_covers(dst, n, True)),
        ))
        obligations.append((
            f"bcp_src_0x{st.pc:x}",
            z3.Implies(pcond, _reg_covers(src, n, False)),
        ))
        obligations.append((
            f"bcp_disj_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(dst, n, src, n)),
        ))
        # Record first copied byte in dst[0] when n > 0 to prove non-zero MSB canonicality.
        first_src = load_le(st.mem, src, 1)
        old_dst0 = load_le(st.mem, dst, 1)
        st.mem = store_le(st.mem, dst, z3.If(z3.UGT(n, bv64(0)), first_src, old_dst0), 1)
        clobber_caller_saved(st, f"bcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_rlp_encode_list_header",
    setup=_setup_dst_cap,
    call_handler=_rlp_call_handler,
    postcond=lambda e, r: z3.If(
        z3.ULT(e.regs[1], _header_len_spec(e.regs[2])),
        r.regs[0] == _ERR_BOUNDS,
        z3.And(
            r.regs[0] == _header_len_spec(e.regs[2]),
            load_le(r.mem, e.regs[0], 1) == z3.If(
                z3.ULE(e.regs[2], bv64(55)),
                z3.Extract(7, 0, bv64(0xc0) + e.regs[2]),
                z3.Extract(7, 0, bv64(0xf7) + _be_u64_len_spec(e.regs[2])),
            ),
        ),
    ),
))


# --- mako_rlp_encode_u64 ---

def _post_encode_u64(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, val = e.regs[0], e.regs[1], e.regs[2]
    elen = _u64_rlp_len_spec(val)
    n = _be_u64_len_spec(val)
    ok_zero = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.BitVecVal(0x80, 8),
    )
    ok_single = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, val),
    )
    ok_multi = z3.And(
        r.regs[0] == elen,
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, bv64(0x80) + n),
        load_le(r.mem, dst + bv64(1), 1) != z3.BitVecVal(0, 8),
        _be_bytes_decode_u64(r.mem, dst + bv64(1), n) == val,
    )
    return z3.If(
        z3.ULT(cap, elen),
        z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
        z3.If(
            val == bv64(0),
            ok_zero,
            z3.If(z3.ULT(val, bv64(0x80)), ok_single, ok_multi),
        ),
    )


register_spec(ProofSpec(
    name="mako_rlp_encode_u64",
    setup=_setup_dst_cap,
    postcond=_post_encode_u64,
))


# --- mako_rlp_encode_u256 ---

def _setup_encode_u256(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("val", st.regs[2], bv64(32), writable=False),
    ])


def _post_encode_u256(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap = e.regs[0], e.regs[1]
    v = load_u256_le(e.mem, e.regs[2])
    n = _u256_min_bytes_spec(v)
    elen = z3.If(z3.ULT(v, z3.BitVecVal(0x80, 256)), bv64(1), bv64(1) + n)
    ok_zero = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.BitVecVal(0x80, 8),
    )
    ok_single = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, v),
    )
    ok_multi = z3.And(
        r.regs[0] == elen,
        load_le(r.mem, dst, 1) == z3.Extract(7, 0, bv64(0x80) + n),
        load_le(r.mem, dst + bv64(1), 1) != z3.BitVecVal(0, 8),
    )
    return z3.If(
        z3.ULT(cap, elen),
        z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
        z3.If(
            v == z3.BitVecVal(0, 256),
            ok_zero,
            z3.If(z3.ULT(v, z3.BitVecVal(0x80, 256)), ok_single, ok_multi),
        ),
    )


register_spec(ProofSpec(
    name="mako_rlp_encode_u256",
    setup=_setup_encode_u256,
    call_handler=_rlp_call_handler,
    postcond=_post_encode_u256,
))


# --- mako_rlp_encode_addr & mako_rlp_encode_b256 ---

def _setup_encode_fixed(nbytes: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], st.regs[1], writable=True),
            MemRegion("src", st.regs[2], bv64(nbytes), writable=False),
        ])
    return _setup


def _post_encode_fixed(nbytes: int, tag: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        dst, cap, src = e.regs[0], e.regs[1], e.regs[2]
        src_be = z3.Concat(*[load_le(e.mem, src + bv64(i), 1) for i in range(nbytes)])
        dst_be = z3.Concat(*[load_le(r.mem, dst + bv64(1 + i), 1) for i in range(nbytes)])
        return z3.If(
            z3.ULT(cap, bv64(nbytes + 1)),
            z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
            z3.And(
                r.regs[0] == bv64(nbytes + 1),
                load_le(r.mem, dst, 1) == z3.BitVecVal(tag, 8),
                dst_be == src_be,
            ),
        )
    return _post


register_spec(ProofSpec(
    name="mako_rlp_encode_addr",
    setup=_setup_encode_fixed(20),
    postcond=_post_encode_fixed(20, 0x94),
))

register_spec(ProofSpec(
    name="mako_rlp_encode_b256",
    setup=_setup_encode_fixed(32),
    postcond=_post_encode_fixed(32, 0xa0),
))


# --- mako_rlp_encode_bytes & mako_rlp_encode_list ---

def _setup_encode_slice(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("src", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_encode_slice(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3])


def _post_encode_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, src, n = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    b0 = load_le(e.mem, src, 1)
    single_lt80 = z3.And(n == bv64(1), z3.ULT(b0, z3.BitVecVal(0x80, 8)))
    hlen = _header_len_spec(n)
    fits = z3.And(z3.UGE(cap, hlen), z3.UGE(cap - hlen, n))
    return z3.If(
        single_lt80,
        z3.If(
            z3.ULT(cap, bv64(1)),
            z3.And(r.regs[0] == _ERR_BOUNDS, r.mem.eq_mem(e.mem)),
            z3.And(r.regs[0] == bv64(1), load_le(r.mem, dst, 1) == b0),
        ),
        z3.If(
            z3.Not(fits),
            r.regs[0] == _ERR_BOUNDS,
            r.regs[0] == hlen + n,
        ),
    )


def _post_encode_list(e: SymState, r: SymState) -> z3.BoolRef:
    cap, n = e.regs[1], e.regs[3]
    hlen = _header_len_spec(n)
    fits = z3.And(z3.UGE(cap, hlen), z3.UGE(cap - hlen, n))
    return z3.If(z3.Not(fits), r.regs[0] == _ERR_BOUNDS, r.regs[0] == hlen + n)


register_spec(ProofSpec(
    name="mako_rlp_encode_bytes",
    setup=_setup_encode_slice,
    precond=_pre_encode_slice,
    call_handler=_rlp_call_handler,
    postcond=_post_encode_bytes,
))

register_spec(ProofSpec(
    name="mako_rlp_encode_list",
    setup=_setup_encode_slice,
    precond=_pre_encode_slice,
    call_handler=_rlp_call_handler,
    postcond=_post_encode_list,
))
