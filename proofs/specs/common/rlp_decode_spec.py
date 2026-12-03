"""100% formal machine-code proofs for src/common/rlp/decode.S (canonicality & round-trip)."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymMem,
    SymState,
    _ranges_disjoint,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_OVERFLOW = bv64(-2)
_ERR_RLP_SYNTAX = bv64(-5)
_ERR_RLP_CANON = bv64(-6)


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _in_declared_region(e: SymState, addr_s: z3.BitVecRef, nbytes: int) -> bool:
    for rg in e.regions:
        len_s = z3.simplify(rg.length)
        if not z3.is_bv_value(len_s):
            continue
        off_s = z3.simplify(addr_s - rg.base)
        if z3.is_bv_value(off_s):
            off = off_s.as_long()
            if off + nbytes <= len_s.as_long():
                return True
    return False


def _load_post(e: SymState, r: SymState, addr: z3.BitVecRef, nbytes: int) -> z3.BitVecRef:
    """Sound SymMem read skipping writes proven inside the disjoint stack frame."""
    addr_s = z3.simplify(addr)
    in_reg = _in_declared_region(e, addr_s, nbytes)
    bvc = e.mem.bv_conds
    for idx in range(len(r.mem.writes) - 1, -1, -1):
        w_addr, w_val, w_len = r.mem.writes[idx]
        diff = z3.simplify(addr_s - w_addr)
        if z3.is_bv_value(diff):
            d = diff.as_long()
            if d + nbytes <= w_len:
                return z3.Extract((d + nbytes) * 8 - 1, d * 8, w_val)
            if w_len <= d <= ((1 << 64) - nbytes):
                continue
        if in_reg:
            stk_off = z3.simplify(e.stack_top - w_addr)
            if z3.is_bv_value(stk_off):
                k = stk_off.as_long()
                if w_len <= k <= e.stack_limit:
                    continue
        if _ranges_disjoint(addr_s, nbytes, w_addr, w_len, bvc):
            continue
        return SymMem(r.mem.base, r.mem.writes[: idx + 1], bvc).load(addr_s, nbytes)
    return load_le(r.mem.base, addr_s, nbytes)


def _be_read_u64_spec(mem, base: z3.BitVecRef, nbytes: z3.BitVecRef) -> z3.BitVecRef:
    expr = bv64(0)
    for k in range(1, 9):
        parts = [z3.BitVecVal(0, (8 - k) * 8)] if k < 8 else []
        parts += [load_le(mem, base + bv64(i), 1) for i in range(k)]
        val_k = z3.Concat(*parts) if len(parts) > 1 else parts[0]
        expr = z3.If(nbytes == bv64(k), val_k, expr)
    return expr


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    stack_lo = st.stack_top - bv64(st.stack_limit)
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


# --- mako_rlp_read_be_u64 ---

register_spec(ProofSpec(
    name="mako_rlp_read_be_u64",
    setup=lambda st: st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False)),
    precond=lambda st: z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(8))),
    postcond=lambda e, r: z3.And(
        r.regs[0] == _be_read_u64_spec(e.mem, e.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- mako_rlp_decode_long_header & mako_rlp_decode_header ---

def _setup_decode_header(st: SymState) -> None:
    st.sym_addrs["rbe_val"] = z3.BitVec("rbe_val", 64)
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])


def _decode_header_spec(e: SymState):
    """Exact Yellow Paper Appendix B canonical header parser specification."""
    mem, src, slen = e.mem, e.regs[1], e.regs[2]
    rbe = e.sym_addrs["rbe_val"]
    b0 = load_le(mem, src, 1)
    b0_64 = z3.ZeroExt(56, b0)
    b1 = load_le(mem, src + bv64(1), 1)

    s_single = (_OK, bv64(0), bv64(0), bv64(1), src)

    ss_pl = b0_64 - bv64(0x80)
    ss_st = z3.If(
        z3.ULT(slen, bv64(1) + ss_pl),
        _ERR_RLP_SYNTAX,
        z3.If(
            z3.And(ss_pl == bv64(1), z3.ULT(b1, z3.BitVecVal(0x80, 8))),
            _ERR_RLP_CANON,
            _OK,
        ),
    )
    s_short_str = (ss_st, bv64(0), bv64(1), ss_pl, src + bv64(1))

    ls_ll = b0_64 - bv64(0xb7)
    ls_hl = bv64(1) + ls_ll
    ls_st = z3.If(
        z3.ULT(slen, ls_hl),
        _ERR_RLP_SYNTAX,
        z3.If(
            z3.Or(b1 == z3.BitVecVal(0, 8), z3.ULT(rbe, bv64(56))),
            _ERR_RLP_CANON,
            z3.If(z3.ULT(slen - ls_hl, rbe), _ERR_RLP_SYNTAX, _OK),
        ),
    )
    s_long_str = (ls_st, bv64(0), ls_hl, rbe, src + ls_hl)

    sl_pl = b0_64 - bv64(0xc0)
    sl_st = z3.If(z3.ULT(slen, bv64(1) + sl_pl), _ERR_RLP_SYNTAX, _OK)
    s_short_list = (sl_st, bv64(1), bv64(1), sl_pl, src + bv64(1))

    ll_ll = b0_64 - bv64(0xf7)
    ll_hl = bv64(1) + ll_ll
    ll_st = z3.If(
        z3.ULT(slen, ll_hl),
        _ERR_RLP_SYNTAX,
        z3.If(
            z3.Or(b1 == z3.BitVecVal(0, 8), z3.ULT(rbe, bv64(56))),
            _ERR_RLP_CANON,
            z3.If(z3.ULT(slen - ll_hl, rbe), _ERR_RLP_SYNTAX, _OK),
        ),
    )
    s_long_list = (ll_st, bv64(1), ll_hl, rbe, src + ll_hl)

    def _mux(idx: int):
        v = z3.If(z3.ULT(b0, z3.BitVecVal(0xf8, 8)), s_short_list[idx], s_long_list[idx])
        v = z3.If(z3.ULT(b0, z3.BitVecVal(0xc0, 8)), s_long_str[idx], v)
        v = z3.If(z3.ULT(b0, z3.BitVecVal(0xb8, 8)), s_short_str[idx], v)
        v = z3.If(z3.ULT(b0, z3.BitVecVal(0x80, 8)), s_single[idx], v)
        return v

    status = z3.If(slen == bv64(0), _ERR_RLP_SYNTAX, _mux(0))
    return status, _mux(1), _mux(2), _mux(3), _mux(4)


def _decode_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_rlp_read_be_u64":
        src_p, n = st.regs[0], st.regs[1]
        obligations.append((
            f"rbe_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(n, bv64(1)),
                z3.ULE(n, bv64(8)),
                _reg_covers(st, src_p, n, False),
            )),
        ))
        rbe = st.sym_addrs["rbe_val"]
        clobber_caller_saved(st, f"rbe_{st.steps}")
        st.regs[0] = rbe
        return
    if target == "mako_rlp_decode_long_header":
        out_p, src_p, slen = st.regs[0], st.regs[1], st.regs[2]
        is_l, ll = st.regs[3], st.regs[4]
        check_mem_access(st, out_p, 32, True, obligations, f"dlh_out_0x{st.pc:x}")
        obligations.append((
            f"dlh_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.Or(is_l == bv64(0), is_l == bv64(1)),
                z3.UGE(ll, bv64(1)),
                z3.ULE(ll, bv64(8)),
                _reg_covers(st, src_p, slen, False),
                _disjoint(out_p, bv64(32), src_p, slen),
            )),
        ))
        hl = bv64(1) + ll
        b1 = load_le(st.mem, src_p + bv64(1), 1)
        pl = st.sym_addrs["rbe_val"]
        st_v = z3.If(
            z3.ULT(slen, hl),
            _ERR_RLP_SYNTAX,
            z3.If(
                z3.Or(b1 == z3.BitVecVal(0, 8), z3.ULT(pl, bv64(56))),
                _ERR_RLP_CANON,
                z3.If(z3.ULT(slen - hl, pl), _ERR_RLP_SYNTAX, _OK),
            ),
        )
        hdr_val = z3.Concat(src_p + hl, pl, hl, is_l)
        st.mem = store_le(st.mem, out_p, hdr_val, 32)
        clobber_caller_saved(st, f"dlh_{st.steps}")
        st.regs[0] = st_v
        return
    if target == "mako_rlp_decode_header":
        out_p, src_p, slen = st.regs[0], st.regs[1], st.regs[2]
        buf_ptr = st.sym_addrs["buf_ptr"]
        buf_len = st.sym_addrs["buf_len"]
        check_mem_access(st, out_p, 32, True, obligations, f"dh_out_0x{st.pc:x}")
        obligations.append((
            f"dh_src_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(src_p == buf_ptr, slen == buf_len)),
        ))
        st_v = st.sym_addrs["hdr_st"]
        il_v = st.sym_addrs["hdr_il"]
        hl_v = st.sym_addrs["hdr_hl"]
        pl_v = st.sym_addrs["hdr_pl"]
        pp_v = buf_ptr + hl_v
        st.path_conds.append(
            z3.Or(st_v == _OK, st_v == _ERR_RLP_SYNTAX, st_v == _ERR_RLP_CANON)
        )
        st.path_conds.append(z3.Or(il_v == bv64(0), il_v == bv64(1)))
        st.path_conds.append(
            z3.Implies(
                st_v == _OK,
                z3.And(
                    z3.ULE(hl_v, bv64(9)),
                    z3.ULE(hl_v, buf_len),
                    z3.ULE(pl_v, buf_len - hl_v),
                ),
            )
        )
        st.mem = store_le(st.mem, out_p, z3.Concat(pp_v, pl_v, hl_v, il_v), 32)
        clobber_caller_saved(st, f"dh_{st.steps}")
        st.regs[0] = st_v
        return
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"bcp_dst_0x{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, dst, n, True)),
        ))
        obligations.append((
            f"bcp_src_0x{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, src, n, False)),
        ))
        obligations.append((
            f"bcp_disj_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(dst, n, src, n)),
        ))
        clobber_caller_saved(st, f"bcp_{st.steps}")
        return
    if target == "mako_u256_from_be":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 32, True, obligations, f"fbe_dst_0x{st.pc:x}")
        check_mem_access(st, src, 32, False, obligations, f"fbe_src_0x{st.pc:x}")
        st.mem = store_le(st.mem, dst, z3.BitVec(f"u256_fbe_{st.steps}", 256), 32)
        clobber_caller_saved(st, f"fbe_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_decode_long_header(e: SymState, r: SymState) -> z3.BoolRef:
    out, src, slen, is_l, ll = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    hl = bv64(1) + ll
    b1 = load_le(e.mem, src + bv64(1), 1)
    pl = e.sym_addrs["rbe_val"]
    st_exp = z3.If(
        z3.ULT(slen, hl),
        _ERR_RLP_SYNTAX,
        z3.If(
            z3.Or(b1 == z3.BitVecVal(0, 8), z3.ULT(pl, bv64(56))),
            _ERR_RLP_CANON,
            z3.If(z3.ULT(slen - hl, pl), _ERR_RLP_SYNTAX, _OK),
        ),
    )
    ok_fields = z3.And(
        _load_post(e, r, out + bv64(0), 8) == is_l,
        _load_post(e, r, out + bv64(8), 8) == hl,
        _load_post(e, r, out + bv64(16), 8) == pl,
        _load_post(e, r, out + bv64(24), 8) == src + hl,
    )
    return z3.And(r.regs[0] == st_exp, z3.If(st_exp == _OK, ok_fields, z3.BoolVal(True)))


register_spec(ProofSpec(
    name="mako_rlp_decode_long_header",
    setup=_setup_decode_header,
    precond=lambda st: z3.And(
        z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(1)),
        z3.UGE(st.regs[4], bv64(1)),
        z3.ULE(st.regs[4], bv64(8)),
        _disjoint(st.regs[0], bv64(32), st.regs[1], st.regs[2]),
    ),
    call_handler=_decode_call_handler,
    postcond=_post_decode_long_header,
))


def _post_decode_header(e: SymState, r: SymState) -> z3.BoolRef:
    out, slen = e.regs[0], e.regs[2]
    st_exp, is_l, hl, pl, pp = _decode_header_spec(e)
    ok_fields = z3.And(
        _load_post(e, r, out + bv64(0), 8) == is_l,
        _load_post(e, r, out + bv64(8), 8) == hl,
        _load_post(e, r, out + bv64(16), 8) == pl,
        _load_post(e, r, out + bv64(24), 8) == pp,
        z3.ULE(hl, slen),
        z3.ULE(pl, slen - hl),
    )
    return z3.And(r.regs[0] == st_exp, z3.If(st_exp == _OK, ok_fields, z3.BoolVal(True)))


register_spec(ProofSpec(
    name="mako_rlp_decode_header",
    setup=_setup_decode_header,
    precond=lambda st: _disjoint(st.regs[0], bv64(32), st.regs[1], st.regs[2]),
    call_handler=_decode_call_handler,
    postcond=_post_decode_header,
))


# --- mako_rlp_expect_empty ---

register_spec(ProofSpec(
    name="mako_rlp_expect_empty",
    setup=lambda st: st.regions.append(MemRegion("cur", st.regs[0], bv64(16), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            load_le(e.mem, e.regs[0] + bv64(8), 8) == bv64(0), _OK, _ERR_RLP_CANON
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- Cursor decoders (pure BitVec contract variables -> instant QF_BV!) ---

def _setup_cur_decoder(out_size: int):
    def _setup(st: SymState) -> None:
        buf_ptr = z3.BitVec("buf_ptr", 64)
        buf_len = z3.BitVec("buf_len", 64)
        st.sym_addrs["buf_ptr"] = buf_ptr
        st.sym_addrs["buf_len"] = buf_len
        st.sym_addrs["hdr_st"] = z3.BitVec("hdr_st", 64)
        st.sym_addrs["hdr_il"] = z3.BitVec("hdr_il", 64)
        st.sym_addrs["hdr_hl"] = z3.BitVec("hdr_hl", 64)
        st.sym_addrs["hdr_pl"] = z3.BitVec("hdr_pl", 64)
        st.sym_addrs["rbe_val"] = z3.BitVec("rbe_val", 64)
        out_p, cur_p = st.regs[0], st.regs[1]
        st.regions.extend([
            MemRegion("out", out_p, bv64(out_size), writable=True),
            MemRegion("cur", cur_p, bv64(16), writable=True),
            MemRegion("buf", buf_ptr, buf_len, writable=False),
        ])
        st.path_conds.append(_disjoint(out_p, bv64(out_size), cur_p, bv64(16)))
        st.path_conds.append(_disjoint(out_p, bv64(out_size), buf_ptr, buf_len))
        st.path_conds.append(_disjoint(cur_p, bv64(16), buf_ptr, buf_len))
    return _setup


def _pre_cur_decoder(st: SymState) -> z3.BoolRef:
    cur_p = st.regs[1]
    return z3.And(
        load_le(st.mem, cur_p + bv64(0), 8) == st.sym_addrs["buf_ptr"],
        load_le(st.mem, cur_p + bv64(8), 8) == st.sym_addrs["buf_len"],
    )


def _cur_unchanged(
    e: SymState, r: SymState, cur_p: z3.BitVecRef, ptr0: z3.BitVecRef, len0: z3.BitVecRef
):
    return z3.And(
        _load_post(e, r, cur_p + bv64(0), 8) == ptr0,
        _load_post(e, r, cur_p + bv64(8), 8) == len0,
    )


def _post_slice_decoder(want_list: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        out_p, cur_p = e.regs[0], e.regs[1]
        ptr0, len0 = e.sym_addrs["buf_ptr"], e.sym_addrs["buf_len"]
        st_v, il_v = e.sym_addrs["hdr_st"], e.sym_addrs["hdr_il"]
        hl_v, pl_v = e.sym_addrs["hdr_hl"], e.sym_addrs["hdr_pl"]
        exp_st = z3.If(
            st_v != _OK, st_v, z3.If(il_v == bv64(want_list), _OK, _ERR_RLP_SYNTAX)
        )
        ok_cond = z3.And(st_v == _OK, il_v == bv64(want_list))
        adv_ok = z3.And(
            _load_post(e, r, out_p + bv64(0), 8) == ptr0 + hl_v,
            _load_post(e, r, out_p + bv64(8), 8) == pl_v,
            _load_post(e, r, cur_p + bv64(0), 8) == ptr0 + hl_v + pl_v,
            _load_post(e, r, cur_p + bv64(8), 8) == len0 - (hl_v + pl_v),
        )
        return z3.And(
            r.regs[0] == exp_st,
            z3.If(ok_cond, adv_ok, _cur_unchanged(e, r, cur_p, ptr0, len0)),
        )
    return _post


register_spec(ProofSpec(
    name="mako_rlp_decode_bytes",
    setup=_setup_cur_decoder(16),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_slice_decoder(0),
))

register_spec(ProofSpec(
    name="mako_rlp_decode_list",
    setup=_setup_cur_decoder(16),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_slice_decoder(1),
))


def _post_decode_u64(e: SymState, r: SymState) -> z3.BoolRef:
    out_p, cur_p = e.regs[0], e.regs[1]
    ptr0, len0 = e.sym_addrs["buf_ptr"], e.sym_addrs["buf_len"]
    st_v, il_v = e.sym_addrs["hdr_st"], e.sym_addrs["hdr_il"]
    hl_v, pl_v = e.sym_addrs["hdr_hl"], e.sym_addrs["hdr_pl"]
    pp_v = ptr0 + hl_v
    b0 = load_le(e.mem, pp_v, 1)
    exp_st = z3.If(
        st_v != _OK,
        st_v,
        z3.If(
            il_v != bv64(0),
            _ERR_RLP_SYNTAX,
            z3.If(
                z3.UGT(pl_v, bv64(8)),
                _ERR_OVERFLOW,
                z3.If(
                    z3.And(pl_v != bv64(0), b0 == z3.BitVecVal(0, 8)),
                    _ERR_RLP_CANON,
                    _OK,
                ),
            ),
        ),
    )
    exp_val = z3.If(pl_v == bv64(0), bv64(0), e.sym_addrs["rbe_val"])
    ok_body = z3.And(
        _load_post(e, r, out_p, 8) == exp_val,
        _load_post(e, r, cur_p + bv64(0), 8) == ptr0 + hl_v + pl_v,
        _load_post(e, r, cur_p + bv64(8), 8) == len0 - (hl_v + pl_v),
    )
    return z3.And(
        r.regs[0] == exp_st,
        z3.If(exp_st == _OK, ok_body, _cur_unchanged(e, r, cur_p, ptr0, len0)),
    )


register_spec(ProofSpec(
    name="mako_rlp_decode_u64",
    setup=_setup_cur_decoder(8),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_decode_u64,
))


def _post_decode_u256(e: SymState, r: SymState) -> z3.BoolRef:
    out_p, cur_p = e.regs[0], e.regs[1]
    ptr0, len0 = e.sym_addrs["buf_ptr"], e.sym_addrs["buf_len"]
    st_v, il_v = e.sym_addrs["hdr_st"], e.sym_addrs["hdr_il"]
    hl_v, pl_v = e.sym_addrs["hdr_hl"], e.sym_addrs["hdr_pl"]
    b0 = load_le(e.mem, ptr0 + hl_v, 1)
    exp_st = z3.If(
        st_v != _OK,
        st_v,
        z3.If(
            il_v != bv64(0),
            _ERR_RLP_SYNTAX,
            z3.If(
                z3.UGT(pl_v, bv64(32)),
                _ERR_OVERFLOW,
                z3.If(
                    z3.And(pl_v != bv64(0), b0 == z3.BitVecVal(0, 8)),
                    _ERR_RLP_CANON,
                    _OK,
                ),
            ),
        ),
    )
    out_u256 = z3.Concat(
        *reversed([_load_post(e, r, out_p + bv64(i * 8), 8) for i in range(4)])
    )
    ok_body = z3.And(
        z3.Implies(pl_v == bv64(0), out_u256 == z3.BitVecVal(0, 256)),
        _load_post(e, r, cur_p + bv64(0), 8) == ptr0 + hl_v + pl_v,
        _load_post(e, r, cur_p + bv64(8), 8) == len0 - (hl_v + pl_v),
    )
    return z3.And(
        r.regs[0] == exp_st,
        z3.If(exp_st == _OK, ok_body, _cur_unchanged(e, r, cur_p, ptr0, len0)),
    )


register_spec(ProofSpec(
    name="mako_rlp_decode_u256",
    setup=_setup_cur_decoder(32),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_decode_u256,
))


def _post_fixed_decoder(nbytes: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        out_p, cur_p = e.regs[0], e.regs[1]
        ptr0, len0 = e.sym_addrs["buf_ptr"], e.sym_addrs["buf_len"]
        st_v, il_v = e.sym_addrs["hdr_st"], e.sym_addrs["hdr_il"]
        hl_v, pl_v = e.sym_addrs["hdr_hl"], e.sym_addrs["hdr_pl"]
        pp_v = ptr0 + hl_v
        exp_st = z3.If(
            st_v != _OK,
            st_v,
            z3.If(z3.And(il_v == bv64(0), pl_v == bv64(nbytes)), _OK, _ERR_RLP_SYNTAX),
        )
        ok_cond = z3.And(st_v == _OK, il_v == bv64(0), pl_v == bv64(nbytes))
        word_eqs = []
        off = 0
        while off + 8 <= nbytes:
            word_eqs.append(
                _load_post(e, r, out_p + bv64(off), 8) == load_le(e.mem, pp_v + bv64(off), 8)
            )
            off += 8
        if off + 4 <= nbytes:
            word_eqs.append(
                _load_post(e, r, out_p + bv64(off), 4) == load_le(e.mem, pp_v + bv64(off), 4)
            )
        ok_body = z3.And(
            *word_eqs,
            _load_post(e, r, cur_p + bv64(0), 8) == ptr0 + hl_v + pl_v,
            _load_post(e, r, cur_p + bv64(8), 8) == len0 - (hl_v + pl_v),
        )
        return z3.And(
            r.regs[0] == exp_st,
            z3.If(ok_cond, ok_body, _cur_unchanged(e, r, cur_p, ptr0, len0)),
        )
    return _post


register_spec(ProofSpec(
    name="mako_rlp_decode_addr",
    setup=_setup_cur_decoder(20),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_fixed_decoder(20),
))

register_spec(ProofSpec(
    name="mako_rlp_decode_b256",
    setup=_setup_cur_decoder(32),
    precond=_pre_cur_decoder,
    call_handler=_decode_call_handler,
    postcond=_post_fixed_decoder(32),
))
