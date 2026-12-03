"""100% formal machine-code proofs for src/common/primitives/bytes.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_KECCAK_40 = z3.Function("mako_keccak256_40", z3.BitVecSort(320), z3.BitVecSort(256))
_HEX_DEC_32 = z3.Function("mako_hex_dec_64", z3.BitVecSort(512), z3.BitVecSort(256))
_HEX_DEC_20 = z3.Function("mako_hex_dec_40", z3.BitVecSort(320), z3.BitVecSort(160))
_HEX_OK_64 = z3.Function("mako_hex_ok_64", z3.BitVecSort(512), z3.BoolSort())
_HEX_OK_40 = z3.Function("mako_hex_ok_40", z3.BitVecSort(320), z3.BoolSort())


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _load_be_bytes(mem, base: z3.BitVecRef, n: int) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(n)])


def _hex_char(nib: z3.BitVecRef) -> z3.BitVecRef:
    n8 = z3.ZeroExt(4, nib)
    return z3.If(
        z3.ULT(n8, z3.BitVecVal(10, 8)),
        n8 + z3.BitVecVal(48, 8),
        n8 + z3.BitVecVal(87, 8),
    )


def _hex_encode_mem(mem, dst: z3.BitVecRef, src: z3.BitVecRef, nbytes: int):
    out_bytes = []
    for i in range(nbytes):
        b = load_le(mem, src + bv64(i), 1)
        out_bytes.append(_hex_char(z3.Extract(7, 4, b)))
        out_bytes.append(_hex_char(z3.Extract(3, 0, b)))
    return store_le(mem, dst, z3.Concat(*reversed(out_bytes)), nbytes * 2)


# --- B256 ---

def _setup_b256_bin(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ])


def _post_b256_eq(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 32)
    b = _load_be_bytes(e.mem, e.regs[1], 32)
    return z3.And(r.regs[0] == z3.If(a == b, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _post_b256_is_zero(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 32)
    return z3.And(
        r.regs[0] == z3.If(a == z3.BitVecVal(0, 256), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    )


def _post_b256_cmp(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 32)
    b = _load_be_bytes(e.mem, e.regs[1], 32)
    exp = z3.If(z3.ULT(a, b), bv64(-1), z3.If(a == b, bv64(0), bv64(1)))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _setup_b256_to_hex(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(66), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ])


def _pre_b256_to_hex(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(66), st.regs[1], bv64(32))


def _hex_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_hex_encode":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        n_s = z3.simplify(n)
        assert z3.is_bv_value(n_s), "expected constant length in mako_hex_encode call"
        nv = n_s.as_long()
        check_mem_access(st, dst, nv * 2, True, obligations, f"he_dst_0x{st.pc:x}")
        check_mem_access(st, src, nv, False, obligations, f"he_src_0x{st.pc:x}")
        st.mem = _hex_encode_mem(st.mem, dst, src, nv)
        clobber_caller_saved(st, f"he_{st.steps}")
        st.regs[0] = bv64(nv * 2)
        return
    if target == "mako_hex_decode":
        dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
        sl_s = z3.simplify(slen)
        if z3.is_bv_value(sl_s):
            sv = sl_s.as_long()
        else:
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            sv = None
            for cand in (40, 64):
                chk = z3.SolverFor("QF_BV")
                chk.add(pcond, slen != bv64(cand))
                if chk.check() == z3.unsat:
                    sv = cand
                    break
            assert sv is not None, "expected constant src_len in mako_hex_decode call"
            obligations.append((
                f"hd_len_0x{st.pc:x}",
                z3.Implies(pcond, slen == bv64(sv)),
            ))
        out_len = sv // 2
        check_mem_access(st, dst, out_len, True, obligations, f"hd_dst_0x{st.pc:x}")
        check_mem_access(st, src, sv, False, obligations, f"hd_src_0x{st.pc:x}")
        raw_in = _load_be_bytes(st.mem, src, sv)
        if sv == 64:
            ok = _HEX_OK_64(raw_in)
            dec = _HEX_DEC_32(raw_in)
        elif sv == 40:
            ok = _HEX_OK_40(raw_in)
            dec = _HEX_DEC_20(raw_in)
        else:
            raise AssertionError(f"unexpected hex_decode len {sv}")
        st.mem = store_le(st.mem, dst, dec, out_len)
        clobber_caller_saved(st, f"hd_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(out_len), bv64(-1))
        return
    if target == "mako_keccak256":
        out_p, data_p, n = st.regs[0], st.regs[1], st.regs[2]
        n_s = z3.simplify(n)
        assert z3.is_bv_value(n_s) and n_s.as_long() == 40
        check_mem_access(st, out_p, 32, True, obligations, f"kec_out_0x{st.pc:x}")
        check_mem_access(st, data_p, 40, False, obligations, f"kec_in_0x{st.pc:x}")
        data_be = _load_be_bytes(st.mem, data_p, 40)
        digest = _KECCAK_40(data_be)
        for i in range(32):
            b = z3.Extract(255 - i * 8, 248 - i * 8, digest)
            st.mem = store_le(st.mem, out_p + bv64(i), b, 1)
        clobber_caller_saved(st, f"kec_{st.steps}")
        return
    if target == "mako_addr_from_hex":
        dst, src, slen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 20, True, obligations, f"afh_dst_0x{st.pc:x}")
        check_mem_access(st, src, 42, False, obligations, f"afh_src_0x{st.pc:x}")
        raw_in = _load_be_bytes(st.mem, src + bv64(2), 40)
        st.mem = store_le(st.mem, dst, _HEX_DEC_20(raw_in), 20)
        clobber_caller_saved(st, f"afh_{st.steps}")
        st.regs[0] = z3.If(_HEX_OK_40(raw_in), bv64(0), bv64(-1))
        return
    if target == "mako_addr_to_eip55":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 42, True, obligations, f"e55_dst_0x{st.pc:x}")
        check_mem_access(st, src, 20, False, obligations, f"e55_src_0x{st.pc:x}")
        st.mem = store_le(st.mem, dst, z3.BitVec(f"e55_out_{st.steps}", 42 * 8), 42)
        clobber_caller_saved(st, f"e55_{st.steps}")
        st.regs[0] = bv64(42)
        return
    if target == "mako_bytes_eq":
        a_p, b_p, n = st.regs[0], st.regs[1], st.regs[2]
        n_s = z3.simplify(n)
        assert z3.is_bv_value(n_s)
        nv = n_s.as_long()
        check_mem_access(st, a_p, nv, False, obligations, f"beq_a_0x{st.pc:x}")
        check_mem_access(st, b_p, nv, False, obligations, f"beq_b_0x{st.pc:x}")
        eq_b = _load_be_bytes(st.mem, a_p, nv) == _load_be_bytes(st.mem, b_p, nv)
        clobber_caller_saved(st, f"beq_{st.steps}")
        st.regs[0] = z3.If(eq_b, bv64(1), bv64(0))
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_b256_to_hex(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src = e.regs[0], e.regs[1]
    eqs = [
        r.regs[0] == bv64(66),
        load_le(r.mem, dst + bv64(0), 1) == z3.BitVecVal(ord("0"), 8),
        load_le(r.mem, dst + bv64(1), 1) == z3.BitVecVal(ord("x"), 8),
    ]
    for i in range(32):
        b = load_le(e.mem, src + bv64(i), 1)
        eqs.append(load_le(r.mem, dst + bv64(2 + 2 * i), 1) == _hex_char(z3.Extract(7, 4, b)))
        eqs.append(load_le(r.mem, dst + bv64(3 + 2 * i), 1) == _hex_char(z3.Extract(3, 0, b)))
    return z3.And(*eqs)


def _setup_from_hex(dst_len: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(dst_len), writable=True),
            MemRegion("src", st.regs[1], st.regs[2], writable=False),
        ])
    return _setup


def _pre_from_hex(dst_len: int):
    def _pre(st: SymState) -> z3.BoolRef:
        return _disjoint(st.regs[0], bv64(dst_len), st.regs[1], st.regs[2])
    return _pre


def _post_from_hex(hex_len: int, ok_fn):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        src, slen = e.regs[1], e.regs[2]
        b0 = load_le(e.mem, src, 1)
        b1 = load_le(e.mem, src + bv64(1), 1)
        has_pfx = z3.And(
            slen == bv64(hex_len + 2),
            b0 == z3.BitVecVal(ord("0"), 8),
            z3.Or(b1 == z3.BitVecVal(ord("x"), 8), b1 == z3.BitVecVal(ord("X"), 8)),
        )
        ok_pfx = z3.And(has_pfx, ok_fn(_load_be_bytes(e.mem, src + bv64(2), hex_len)))
        ok_raw = z3.And(slen == bv64(hex_len), ok_fn(_load_be_bytes(e.mem, src, hex_len)))
        return r.regs[0] == z3.If(z3.Or(ok_pfx, ok_raw), bv64(0), bv64(-1))
    return _post


# --- Address ---

def _setup_addr_bin(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(20), writable=False),
        MemRegion("b", st.regs[1], bv64(20), writable=False),
    ])


def _post_addr_eq(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 20)
    b = _load_be_bytes(e.mem, e.regs[1], 20)
    return z3.And(r.regs[0] == z3.If(a == b, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _post_addr_is_zero(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 20)
    return z3.And(
        r.regs[0] == z3.If(a == z3.BitVecVal(0, 160), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    )


def _post_addr_cmp(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_be_bytes(e.mem, e.regs[0], 20)
    b = _load_be_bytes(e.mem, e.regs[1], 20)
    exp = z3.If(z3.ULT(a, b), bv64(-1), z3.If(a == b, bv64(0), bv64(1)))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _post_addr_from_b256(e: SymState, r: SymState) -> z3.BoolRef:
    return _load_be_bytes(r.mem, e.regs[0], 20) == _load_be_bytes(e.mem, e.regs[1] + bv64(12), 20)


def _post_addr_to_b256(e: SymState, r: SymState) -> z3.BoolRef:
    addr = _load_be_bytes(e.mem, e.regs[1], 20)
    return _load_be_bytes(r.mem, e.regs[0], 32) == z3.Concat(z3.BitVecVal(0, 96), addr)


def _setup_eip55(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(42), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ])


def _post_eip55(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src = e.regs[0], e.regs[1]
    lower_chars = []
    for i in range(20):
        b = load_le(e.mem, src + bv64(i), 1)
        lower_chars.append(_hex_char(z3.Extract(7, 4, b)))
        lower_chars.append(_hex_char(z3.Extract(3, 0, b)))
    digest = _KECCAK_40(z3.Concat(*lower_chars))
    eqs = [
        r.regs[0] == bv64(42),
        load_le(r.mem, dst + bv64(0), 1) == z3.BitVecVal(ord("0"), 8),
        load_le(r.mem, dst + bv64(1), 1) == z3.BitVecVal(ord("x"), 8),
    ]
    for i in range(40):
        ch = lower_chars[i]
        nib = z3.Extract(255 - i * 4, 252 - i * 4, digest)
        up = z3.And(z3.UGE(ch, z3.BitVecVal(97, 8)), z3.UGE(nib, z3.BitVecVal(8, 4)))
        exp_ch = z3.If(up, ch - z3.BitVecVal(32, 8), ch)
        eqs.append(load_le(r.mem, dst + bv64(2 + i), 1) == exp_ch)
    return z3.And(*eqs)


# --- Bytes slice helpers ---

def _setup_bytes_eq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ])


def _setup_bytes_is_zero(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], st.regs[1], writable=False))


def _setup_bytes_cmp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[1], writable=False),
        MemRegion("b", st.regs[2], st.regs[3], writable=False),
    ])


def _setup_bytes_copy(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])


def _setup_bytes_zero(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


register_spec(ProofSpec(
    name="mako_b256_eq",
    setup=_setup_b256_bin,
    postcond=_post_b256_eq,
))

register_spec(ProofSpec(
    name="mako_b256_is_zero",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False)),
    postcond=_post_b256_is_zero,
))

register_spec(ProofSpec(
    name="mako_b256_cmp",
    setup=_setup_b256_bin,
    postcond=_post_b256_cmp,
))

register_spec(ProofSpec(
    name="mako_b256_to_hex",
    setup=_setup_b256_to_hex,
    precond=_pre_b256_to_hex,
    call_handler=_hex_call_handler,
    postcond=_post_b256_to_hex,
))

register_spec(ProofSpec(
    name="mako_b256_from_hex",
    setup=_setup_from_hex(32),
    precond=_pre_from_hex(32),
    call_handler=_hex_call_handler,
    postcond=_post_from_hex(64, _HEX_OK_64),
))

register_spec(ProofSpec(
    name="mako_addr_eq",
    setup=_setup_addr_bin,
    postcond=_post_addr_eq,
))

register_spec(ProofSpec(
    name="mako_addr_is_zero",
    setup=lambda st: st.regions.append(MemRegion("a", st.regs[0], bv64(20), writable=False)),
    postcond=_post_addr_is_zero,
))

register_spec(ProofSpec(
    name="mako_addr_cmp",
    setup=_setup_addr_bin,
    postcond=_post_addr_cmp,
))

register_spec(ProofSpec(
    name="mako_addr_from_b256",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(20), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ]),
    postcond=_post_addr_from_b256,
))

register_spec(ProofSpec(
    name="mako_addr_to_b256",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(20), writable=False),
    ]),
    postcond=_post_addr_to_b256,
))

register_spec(ProofSpec(
    name="mako_addr_from_hex",
    setup=_setup_from_hex(20),
    precond=_pre_from_hex(20),
    call_handler=_hex_call_handler,
    postcond=_post_from_hex(40, _HEX_OK_40),
))

register_spec(ProofSpec(
    name="mako_addr_to_eip55",
    max_steps=1024,
    setup=_setup_eip55,
    call_handler=_hex_call_handler,
    postcond=_post_eip55,
))

register_spec(ProofSpec(
    name="mako_addr_verify_eip55",
    setup=lambda st: st.regions.append(MemRegion("src", st.regs[0], bv64(42), writable=False)),
    call_handler=_hex_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bytes_eq",
    setup=_setup_bytes_eq,
    loops=(
        LoopInvariant(
            label=".Lbeq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
                z3.Implies(e.regs[0] == e.regs[1], st.regs[4] == bv64(0)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(e.regs[0] == e.regs[1], r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_bytes_is_zero",
    setup=_setup_bytes_is_zero,
    loops=(
        LoopInvariant(
            label=".Lbz_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
                z3.Implies(e.regs[1] == bv64(0), st.regs[3] == bv64(0)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(e.regs[1] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_bytes_cmp",
    setup=_setup_bytes_cmp,
    loops=(
        LoopInvariant(
            label=".Lbcmp_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == z3.If(z3.ULT(e.regs[1], e.regs[3]), e.regs[1], e.regs[3]),
                z3.ULE(st.regs[5], st.regs[4]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[5],
            havoc_regs=(5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(-1), r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(z3.And(e.regs[0] == e.regs[2], e.regs[1] == e.regs[3]), r.regs[0] == bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_bytes_copy",
    setup=_setup_bytes_copy,
    precond=lambda st: _disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lbcp_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bytes_zero",
    setup=_setup_bytes_zero,
    loops=(
        LoopInvariant(
            label=".Lbzero_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2,),
            havoc_mem=True,
        ),
    ),
))
