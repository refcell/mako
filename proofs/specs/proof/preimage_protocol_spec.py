"""100% formal machine-code proofs for src/proof/preimage/protocol.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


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


def _be32(v: z3.BitVecRef) -> z3.BitVecRef:
    b0 = z3.Extract(31, 24, v)
    b1 = z3.Extract(23, 16, v)
    b2 = z3.Extract(15, 8, v)
    b3 = z3.Extract(7, 0, v)
    return z3.Concat(b3, b2, b1, b0)


def _be64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


# --- 1. mako_preimage_io_write_all ---

def _setup_io_write_all(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("buf", st.regs[1], st.regs[2], writable=False))


def _io_write_all_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "__indirect_x22":
        raise AssertionError(f"unexpected target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    buf_base = st.regions[1].base
    buf_len = st.regions[1].length
    ptr, n = st.regs[1], st.regs[2]
    obligations.append((
        f"write_slice_bounds_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.UGT(n, bv64(0)),
                z3.UGE(ptr, buf_base),
                z3.ULE(n, buf_len),
                z3.ULE(ptr - buf_base, buf_len - n),
            ),
        ),
    ))
    clobber_caller_saved(st, f"wr_{st.steps}")


def _io_wa_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        z3.UGT(st.regs[21], bv64(0)),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[20] == e.regs[1] + (e.regs[2] - st.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_preimage_io_write_all",
    setup=_setup_io_write_all,
    call_handler=_io_write_all_call,
    loops=(
        LoopInvariant(
            label=".Lpio_wa_loop",
            invariant=_io_wa_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO),
))


# --- 2. mako_preimage_io_read_exact ---

def _setup_io_read_exact(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("buf", st.regs[1], st.regs[2], writable=True))


def _io_read_exact_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "__indirect_x22":
        raise AssertionError(f"unexpected target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    buf_base = st.regions[1].base
    buf_len = st.regions[1].length
    ptr, n = st.regs[1], st.regs[2]
    obligations.append((
        f"read_slice_bounds_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.UGT(n, bv64(0)),
                z3.UGE(ptr, buf_base),
                z3.ULE(n, buf_len),
                z3.ULE(ptr - buf_base, buf_len - n),
            ),
        ),
    ))
    clobber_caller_saved(st, f"rd_{st.steps}")


def _io_re_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        z3.UGT(st.regs[21], bv64(0)),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[20] == e.regs[1] + (e.regs[2] - st.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_preimage_io_read_exact",
    setup=_setup_io_read_exact,
    precond=lambda st: _disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]),
    call_handler=_io_read_exact_call,
    loops=(
        LoopInvariant(
            label=".Lpio_re_loop",
            invariant=_io_re_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO),
))


# --- 3. Verified byte-copy primitive + Hint & Response pure frame codecs ---

def _setup_copy(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[2], writable=True))
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))
    st.sym_addrs["k_idx"] = z3.BitVec("k_idx", 64)
    st.sym_addrs["a_out"] = z3.BitVec("a_out", 64)


def _copy_inv(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, n, ret_v = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k = e.sym_addrs["k_idx"]
    a = e.sym_addrs["a_out"]
    outside = z3.Or(z3.ULT(a, dst), z3.UGE(a, dst + n))
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == n,
        st.regs[3] == ret_v,
        z3.ULE(st.regs[4], n),
        z3.Implies(
            z3.ULT(k, st.regs[4]),
            load_le(st.mem, dst + k, 1) == load_le(st.mem, src + k, 1),
        ),
        z3.Implies(
            z3.ULT(k, n),
            load_le(st.mem, src + k, 1) == load_le(e.mem, src + k, 1),
        ),
        z3.Implies(outside, load_le(st.mem, a, 1) == load_le(e.mem, a, 1)),
    )


def _copy_post(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src, n, ret_v = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k = e.sym_addrs["k_idx"]
    a = e.sym_addrs["a_out"]
    outside = z3.Or(z3.ULT(a, dst), z3.UGE(a, dst + n))
    return z3.And(
        r.regs[0] == ret_v,
        z3.Implies(z3.ULT(k, n), load_le(r.mem, dst + k, 1) == load_le(e.mem, src + k, 1)),
        z3.Implies(outside, load_le(r.mem, a, 1) == load_le(e.mem, a, 1)),
    )


register_spec(ProofSpec(
    name="mako_preimage_copy_ret",
    setup=_setup_copy,
    precond=lambda st: _disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lpcr_loop",
            invariant=_copy_inv,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=_copy_post,
))


def _setup_frame_enc(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))
    st.regions.append(MemRegion("src", st.regs[2], st.regs[3], writable=False))
    st.sym_addrs["k_idx"] = z3.BitVec("k_idx", 64)


def _frame_copy_call(hdr_bytes: int):
    def _handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_preimage_copy_ret":
            raise AssertionError(f"unexpected call target {target}")
        dst_p, src_p, n, ret_v = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        _check_slice_in_regions(st, dst_p, n, True, obligations, f"cp_dst_0x{st.pc:x}")
        _check_slice_in_regions(st, src_p, n, False, obligations, f"cp_src_0x{st.pc:x}")
        obligations.append((
            f"cp_disjoint_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(dst_p, n, src_p, n)),
        ))
        hdr_base = st.regions[0].base
        obligations.append((
            f"cp_hdr_disjoint_dst_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(hdr_base, bv64(hdr_bytes), dst_p, n)),
        ))
        obligations.append((
            f"cp_hdr_disjoint_src_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(hdr_base, bv64(hdr_bytes), src_p, n)),
        ))
        assert len(st.mem.writes) == 1 and st.mem.writes[0][2] == hdr_bytes
        hdr_val = load_le(st.mem, hdr_base, hdr_bytes)
        k = st.sym_addrs["k_idx"]
        from aarch64_sem import BV64, BV8, SymMem
        new_arr = z3.Array(f"cp_mem_{st.steps}", BV64, BV8)
        st.path_conds.append(load_le(new_arr, hdr_base, hdr_bytes) == hdr_val)
        st.path_conds.append(z3.Implies(
            z3.ULT(k, n),
            z3.Select(new_arr, dst_p + k) == z3.Select(st.mem.base, src_p + k),
        ))
        st.mem = SymMem(new_arr)
        clobber_caller_saved(st, f"cp_{st.steps}")
        st.regs[0] = ret_v
    return _handler


def _hint_enc_post(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, src, n = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k = e.sym_addrs["k_idx"]
    valid = z3.And(z3.ULE(n, bv64(0xFFFFFFFF)), z3.ULE(n + bv64(4), cap))
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == n + bv64(4),
            load_le(r.mem, dst, 4) == _be32(z3.Extract(31, 0, n)),
            z3.Implies(
                z3.ULT(k, n),
                r.mem.load(dst + bv64(4) + k, 1, extra_conds=[z3.ULT(k, n)])
                == load_le(e.mem, src + k, 1),
            ),
        ),
        r.regs[0] == _MAKO_ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_preimage_hint_frame_encode",
    setup=_setup_frame_enc,
    precond=lambda st: _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
    call_handler=_frame_copy_call(4),
    postcond=_hint_enc_post,
))


def _setup_frame_dec(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out_len", st.regs[2], bv64(8), writable=True))


def _hint_dec_post(e: SymState, r: SymState) -> z3.BoolRef:
    frame, flen, out_p = e.regs[0], e.regs[1], e.regs[2]
    plen = z3.ZeroExt(32, _be32(load_le(e.mem, frame, 4)))
    valid = z3.And(z3.UGE(flen, bv64(4)), z3.ULE(plen + bv64(4), flen))
    return z3.If(
        valid,
        z3.And(r.regs[0] == _MAKO_OK, load_le(r.mem, out_p, 8) == plen),
        z3.And(r.regs[0] == _MAKO_ERR_BOUNDS, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_preimage_hint_frame_decode",
    setup=_setup_frame_dec,
    postcond=_hint_dec_post,
))


def _resp_enc_post(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, src, n = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k = e.sym_addrs["k_idx"]
    valid = z3.And(
        z3.UGE(cap, bv64(8)),
        z3.ULE(n, cap - bv64(8)),
        z3.Extract(63, 63, n + bv64(8)) == z3.BitVecVal(0, 1),
    )
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == n + bv64(8),
            load_le(r.mem, dst, 8) == _be64(n),
            z3.Implies(
                z3.ULT(k, n),
                r.mem.load(dst + bv64(8) + k, 1, extra_conds=[z3.ULT(k, n)])
                == load_le(e.mem, src + k, 1),
            ),
        ),
        r.regs[0] == _MAKO_ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_preimage_resp_frame_encode",
    setup=_setup_frame_enc,
    precond=lambda st: _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
    call_handler=_frame_copy_call(8),
    postcond=_resp_enc_post,
))


def _resp_dec_post(e: SymState, r: SymState) -> z3.BoolRef:
    frame, flen, out_p = e.regs[0], e.regs[1], e.regs[2]
    plen = _be64(load_le(e.mem, frame, 8))
    valid = z3.And(z3.UGE(flen, bv64(8)), z3.ULE(plen, flen - bv64(8)))
    return z3.If(
        valid,
        z3.And(r.regs[0] == _MAKO_OK, load_le(r.mem, out_p, 8) == plen),
        z3.And(r.regs[0] == _MAKO_ERR_BOUNDS, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_preimage_resp_frame_decode",
    setup=_setup_frame_dec,
    postcond=_resp_dec_post,
))


# --- 4. Compositional streaming protocol calls ---

def _check_slice_in_regions(
    st: SymState,
    ptr: z3.BitVecRef,
    n: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    allowed = [
        z3.And(
            z3.UGE(ptr, stack_lo),
            z3.ULE(n, bv64(st.stack_limit)),
            z3.ULE(ptr - stack_lo, bv64(st.stack_limit) - n),
        )
    ]
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(n, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - n),
                )
            )
    obligations.append((
        f"slice_{'wr' if writable else 'rd'}_{tag}",
        z3.Implies(pcond, z3.Or(n == bv64(0), *allowed)),
    ))


def _proto_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_preimage_key_type":
        key_ptr = st.regs[0]
        check_mem_access(st, key_ptr, 32, False, obligations, f"kt_0x{st.pc:x}")
        b0 = z3.ZeroExt(56, load_le(st.mem, key_ptr, 1))
        clobber_caller_saved(st, f"kt_{st.steps}")
        st.regs[0] = z3.If(z3.And(z3.UGE(b0, bv64(1)), z3.ULE(b0, bv64(6))), b0, _MAKO_ERR_INVALID)
        return
    if target == "mako_preimage_io_write_all":
        vt, buf, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, vt, 64, False, obligations, f"wa_vt_0x{st.pc:x}")
        _check_slice_in_regions(st, buf, n, False, obligations, f"wa_buf_0x{st.pc:x}")
        clobber_caller_saved(st, f"wa_{st.steps}")
        res = z3.BitVec(f"wa_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "mako_preimage_io_read_exact":
        vt, buf, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, vt, 64, False, obligations, f"re_vt_0x{st.pc:x}")
        _check_slice_in_regions(st, buf, n, True, obligations, f"re_buf_0x{st.pc:x}")
        if z3.is_bv_value(z3.simplify(n)):
            n_val = z3.simplify(n).as_long()
            if n_val in (1, 4, 8):
                fresh = z3.BitVec(f"io_rx_{st.steps}", n_val * 8)
                st.mem = st.mem.store(buf, fresh, n_val)
        clobber_caller_saved(st, f"re_{st.steps}")
        res = z3.BitVec(f"re_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_hint_write(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("hint", st.regs[1], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_preimage_hint_write",
    setup=_setup_hint_write,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[2], bv64(0xFFFFFFFF)),
        r.regs[0] == _MAKO_ERR_BOUNDS,
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO),
    ),
))


def _setup_hint_read(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("buf", st.regs[1], st.regs[2], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[3], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_preimage_hint_read",
    setup=_setup_hint_read,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO, r.regs[0] == _MAKO_ERR_BOUNDS),
        z3.Implies(r.regs[0] == _MAKO_OK, z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2])),
    ),
))


def _setup_hint_ack(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))


register_spec(ProofSpec(
    name="mako_preimage_hint_ack",
    setup=_setup_hint_ack,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO),
))


def _setup_oracle_get(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[4], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_preimage_oracle_get",
    setup=_setup_oracle_get,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == _MAKO_OK,
            r.regs[0] == _MAKO_ERR_INVALID,
            r.regs[0] == _MAKO_ERR_BOUNDS,
            r.regs[0] == _MAKO_ERR_IO,
        ),
        z3.Implies(r.regs[0] == _MAKO_OK, z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[3])),
    ),
))


def _setup_oracle_get_exact(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("key", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("buf", st.regs[2], st.regs[3], writable=True))


register_spec(ProofSpec(
    name="mako_preimage_oracle_get_exact",
    setup=_setup_oracle_get_exact,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))


def _setup_oracle_read_req(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("out_key", st.regs[1], bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_preimage_oracle_read_req",
    setup=_setup_oracle_read_req,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK,
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_IO,
    ),
))


def _setup_oracle_write_resp(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("val", st.regs[1], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_preimage_oracle_write_resp",
    setup=_setup_oracle_write_resp,
    call_handler=_proto_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_IO),
))
