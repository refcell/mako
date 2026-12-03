"""100% formal machine-code proofs for src/utilities/http/{parse,resp}.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_HTTP_REQ_SIZE = 80
_HTTP_MAX_HDR = 8192
_HTTP_MAX_BODY = 16_777_216
_ERR_INVALID = -1
_ERR_OVERFLOW = -2
_ERR_BOUNDS = -4
_ERR_NOT_FOUND = -13

_HTTP_CLEN_OFF = 40
_HTTP_BODY_OFF = 48
_HTTP_BODY_LEN = 56
_HTTP_TOTAL_LEN = 64


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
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


def _ascii_lower(b8: z3.BitVecRef) -> z3.BitVecRef:
    is_upper = z3.And(z3.UGE(b8, z3.BitVecVal(65, 8)), z3.ULE(b8, z3.BitVecVal(90, 8)))
    return z3.If(is_upper, b8 | z3.BitVecVal(0x20, 8), b8)


def _in_buf(ptr: z3.BitVecRef, n: z3.BitVecRef, breg: MemRegion) -> z3.BoolRef:
    return z3.And(
        z3.UGE(ptr, breg.base),
        z3.ULE(n, breg.length),
        z3.ULE(ptr - breg.base, breg.length - n),
    )


# --- 1. mako_http_find_byte ---


def _setup_find_byte(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False))
    st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))


def _inv_find_byte(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == (e.regs[3] & bv64(0xFF)),
        z3.UGE(st.regs[4], e.regs[1]),
        z3.ULE(st.regs[4], e.regs[2]),
        st.mem.eq_mem(e.mem),
    )


def _post_find_byte(e: SymState, r: SymState) -> z3.BoolRef:
    buf, start, end, needle = e.regs[0], e.regs[1], e.regs[2], z3.Extract(7, 0, e.regs[3])
    hit = z3.And(
        z3.UGE(r.regs[0], start),
        z3.ULT(r.regs[0], end),
        load_le(e.mem, buf + r.regs[0], 1) == needle,
    )
    return z3.And(z3.Or(hit, r.regs[0] == bv64(_ERR_NOT_FOUND)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_http_find_byte",
    setup=_setup_find_byte,
    loops=(
        LoopInvariant(
            label=".Lhttp_fb_loop",
            invariant=_inv_find_byte,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5),
        ),
    ),
    postcond=_post_find_byte,
))


# --- 2. mako_http_find_crlf ---


def _inv_find_crlf(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(e.regs[2], bv64(2)),
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[2] - bv64(1),
        st.regs[5] == bv64(0x0A0D),
        z3.UGE(st.regs[4], e.regs[1]),
        z3.ULE(st.regs[4], e.regs[2]),
        st.mem.eq_mem(e.mem),
    )


def _post_find_crlf(e: SymState, r: SymState) -> z3.BoolRef:
    buf, start, end = e.regs[0], e.regs[1], e.regs[2]
    hit = z3.And(
        z3.UGE(end, bv64(2)),
        z3.UGE(r.regs[0], start),
        z3.ULE(r.regs[0] + bv64(2), end),
        load_le(e.mem, buf + r.regs[0], 2) == z3.BitVecVal(0x0A0D, 16),
    )
    return z3.And(z3.Or(hit, r.regs[0] == bv64(_ERR_NOT_FOUND)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_http_find_crlf",
    setup=_setup_find_byte,
    loops=(
        LoopInvariant(
            label=".Lhttp_crlf_loop",
            invariant=_inv_find_crlf,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 6),
        ),
    ),
    postcond=_post_find_crlf,
))


# --- 3. mako_http_find_hdr_end ---


def _setup_find_hdr_end(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))


def _inv_find_hdr_end(e: SymState, st: SymState) -> z3.BoolRef:
    length = e.regs[1]
    cap = z3.If(z3.ULT(length, bv64(_HTTP_MAX_HDR)), length, bv64(_HTTP_MAX_HDR))
    stop = cap - bv64(3)
    return z3.And(
        z3.UGE(cap, bv64(4)),
        st.regs[0] == e.regs[0],
        st.regs[1] == length,
        st.regs[2] == bv64(_HTTP_MAX_HDR),
        st.regs[3] == cap,
        st.regs[4] == stop,
        st.regs[5] == bv64(0x0A0D0A0D),
        z3.ULE(st.regs[6], stop),
        st.mem.eq_mem(e.mem),
    )


def _post_find_hdr_end(e: SymState, r: SymState) -> z3.BoolRef:
    buf, length = e.regs[0], e.regs[1]
    cap = z3.If(z3.ULT(length, bv64(_HTTP_MAX_HDR)), length, bv64(_HTTP_MAX_HDR))
    hit = z3.And(
        z3.UGE(r.regs[0], bv64(4)),
        z3.ULE(r.regs[0], cap),
        load_le(e.mem, buf + r.regs[0] - bv64(4), 4) == z3.BitVecVal(0x0A0D0A0D, 32),
    )
    nf = z3.And(z3.ULT(length, bv64(_HTTP_MAX_HDR)), r.regs[0] == bv64(_ERR_NOT_FOUND))
    bnd = z3.And(z3.UGE(length, bv64(_HTTP_MAX_HDR)), r.regs[0] == bv64(_ERR_BOUNDS))
    return z3.And(z3.Or(hit, nf, bnd), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_http_find_hdr_end",
    setup=_setup_find_hdr_end,
    loops=(
        LoopInvariant(
            label=".Lhttp_he_loop",
            invariant=_inv_find_hdr_end,
            variant=lambda e, st: st.regs[4] - st.regs[6],
            havoc_regs=(6, 7),
        ),
    ),
    postcond=_post_find_hdr_end,
))


# --- 4. mako_http_ascii_eq_ci ---

_K_EQCI = z3.BitVec("k_http_eqci", 64)


def _setup_eq_ci(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ])


def _inv_eq_ci(e: SymState, st: SymState) -> z3.BoolRef:
    a, b, n = e.regs[0], e.regs[1], e.regs[2]
    idx = st.regs[3]
    k = _K_EQCI
    return z3.And(
        st.regs[0] == a,
        st.regs[1] == b,
        st.regs[2] == n,
        z3.ULE(idx, n),
        z3.Implies(
            z3.ULT(k, idx),
            _ascii_lower(load_le(e.mem, a + k, 1)) == _ascii_lower(load_le(e.mem, b + k, 1)),
        ),
        st.mem.eq_mem(e.mem),
    )


def _post_eq_ci(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, n = e.regs[0], e.regs[1], e.regs[2]
    k = _K_EQCI
    idx = r.regs[3]
    yes = z3.And(
        r.regs[0] == bv64(1),
        z3.Implies(
            z3.ULT(k, n),
            _ascii_lower(load_le(e.mem, a + k, 1)) == _ascii_lower(load_le(e.mem, b + k, 1)),
        ),
    )
    no = z3.And(
        r.regs[0] == bv64(0),
        z3.ULT(idx, n),
        _ascii_lower(load_le(e.mem, a + idx, 1)) != _ascii_lower(load_le(e.mem, b + idx, 1)),
    )
    return z3.And(z3.Or(yes, no), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_http_ascii_eq_ci",
    setup=_setup_eq_ci,
    loops=(
        LoopInvariant(
            label=".Lhttp_eqci_loop",
            invariant=_inv_eq_ci,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7),
        ),
    ),
    postcond=_post_eq_ci,
))


# --- 5. mako_http_trim_ows ---

_TRIM_END = z3.BitVec("trim_end_0", 64)


def _setup_trim_ows(st: SymState) -> None:
    buf, off, length, out_off, out_len = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    st.regions.extend([
        MemRegion("buf", buf, _TRIM_END, writable=False),
        MemRegion("out_off", out_off, bv64(8), writable=True),
        MemRegion("out_len", out_len, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _TRIM_END == off + length,
        z3.ULE(off, _TRIM_END),
        _disjoint(buf, _TRIM_END, out_off, bv64(8)),
        _disjoint(buf, _TRIM_END, out_len, bv64(8)),
        _disjoint(out_off, bv64(8), out_len, bv64(8)),
    ])


def _inv_trim_l(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        st.regs[5] == _TRIM_END,
        z3.UGE(st.regs[1], e.regs[1]),
        z3.ULE(st.regs[1], _TRIM_END),
        st.mem.eq_mem(e.mem),
    )


def _inv_trim_r(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[4],
        z3.UGE(st.regs[1], e.regs[1]),
        z3.ULE(st.regs[1], st.regs[5]),
        z3.ULE(st.regs[5], _TRIM_END),
        st.mem.eq_mem(e.mem),
    )


def _post_trim_ows(e: SymState, r: SymState) -> z3.BoolRef:
    off, length, out_off, out_len = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    oo = load_le(r.mem, out_off, 8)
    ol = load_le(r.mem, out_len, 8)
    return z3.And(
        z3.UGE(oo, off),
        z3.ULE(oo, oo + ol),
        z3.ULE(oo + ol, _TRIM_END),
        z3.ULE(ol, length),
    )


register_spec(ProofSpec(
    name="mako_http_trim_ows",
    setup=_setup_trim_ows,
    loops=(
        LoopInvariant(
            label=".Lhttp_trim_l",
            invariant=_inv_trim_l,
            variant=lambda e, st: _TRIM_END - st.regs[1],
            havoc_regs=(1, 5, 6),
        ),
        LoopInvariant(
            label=".Lhttp_trim_r",
            invariant=_inv_trim_r,
            variant=lambda e, st: st.regs[5] - st.regs[1],
            havoc_regs=(1, 5, 6, 7),
        ),
    ),
    postcond=_post_trim_ows,
))


# --- 6. mako_http_check_ver ---


def _post_check_ver(e: SymState, r: SymState) -> z3.BoolRef:
    w = load_le(e.mem, e.regs[0], 8)
    v11 = bv64(0x312E312F50545448)
    v10 = bv64(0x302E312F50545448)
    exp = z3.If(w == v11, bv64(1), z3.If(w == v10, bv64(0), bv64(_ERR_INVALID)))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_http_check_ver",
    setup=lambda st: st.regions.append(MemRegion("p", st.regs[0], bv64(8), writable=False)),
    postcond=_post_check_ver,
))


# --- 7. mako_http_parse_method ---


def _setup_parse_method(st: SymState) -> None:
    buf, out = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("buf", buf, bv64(8), writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])
    st.path_conds.append(_disjoint(buf, bv64(8), out, bv64(8)))


def _post_parse_method(e: SymState, r: SymState) -> z3.BoolRef:
    po = load_le(r.mem, e.regs[1], 8)
    ok_case = z3.And(
        z3.UGE(r.regs[0], bv64(1)),
        z3.ULE(r.regs[0], bv64(4)),
        z3.Or(po == bv64(4), po == bv64(5), po == bv64(8)),
    )
    return z3.Or(ok_case, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)))


register_spec(ProofSpec(
    name="mako_http_parse_method",
    setup=_setup_parse_method,
    postcond=_post_parse_method,
))


# --- Shared compositional call handler for HTTP parser functions ---


def _http_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    breg = st.regions[0]
    if target == "mako_http_check_ver":
        check_mem_access(st, st.regs[0], 8, False, obligations, f"cv_buf_0x{st.pc:x}")
        clobber_caller_saved(st, f"cv_{st.steps}")
        rc = z3.BitVec(f"cv_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(1), rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_http_parse_method":
        out = st.regs[1]
        check_mem_access(st, st.regs[0], 8, False, obligations, f"pm_buf_0x{st.pc:x}")
        check_mem_access(st, out, 8, True, obligations, f"pm_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"pm_{st.steps}")
        rc = z3.BitVec(f"pm_rc_{st.steps}", 64)
        po = z3.BitVec(f"pm_po_{st.steps}", 64)
        st.mem = st.mem.store(out, po, 8)
        st.path_conds.append(z3.Or(
            z3.And(
                z3.UGE(rc, bv64(1)),
                z3.ULE(rc, bv64(4)),
                z3.UGE(po, bv64(4)),
                z3.ULE(po, bv64(8)),
            ),
            rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    if target == "mako_http_find_byte":
        start, end = st.regs[1], st.regs[2]
        obligations.append((
            f"fb_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(st.regs[0] == breg.base, z3.ULE(start, end), z3.ULE(end, breg.length)),
            ),
        ))
        clobber_caller_saved(st, f"fb_{st.steps}")
        res = z3.BitVec(f"fb_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(res, start), z3.ULT(res, end)), res == bv64(_ERR_NOT_FOUND))
        )
        st.regs[0] = res
        return
    if target == "mako_http_find_crlf":
        start, end = st.regs[1], st.regs[2]
        obligations.append((
            f"crlf_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(st.regs[0] == breg.base, z3.ULE(start, end), z3.ULE(end, breg.length)),
            ),
        ))
        clobber_caller_saved(st, f"crlf_{st.steps}")
        res = z3.BitVec(f"crlf_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(end, bv64(2)), z3.UGE(res, start), z3.ULE(res + bv64(2), end)),
            res == bv64(_ERR_NOT_FOUND),
        ))
        st.regs[0] = res
        return
    if target == "mako_http_find_hdr_end":
        length = st.regs[1]
        obligations.append((
            f"he_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == breg.base, z3.ULE(length, breg.length))),
        ))
        clobber_caller_saved(st, f"he_{st.steps}")
        res = z3.BitVec(f"he_ret_{st.steps}", 64)
        cap = z3.If(z3.ULT(length, bv64(_HTTP_MAX_HDR)), length, bv64(_HTTP_MAX_HDR))
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(res, bv64(4)), z3.ULE(res, cap)),
            res == bv64(_ERR_NOT_FOUND),
            res == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = res
        return
    if target == "mako_http_ascii_eq_ci":
        a, n = st.regs[0], st.regs[2]
        obligations.append((
            f"eqci_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _in_buf(a, n, breg)),
        ))
        clobber_caller_saved(st, f"eqci_{st.steps}")
        res = z3.BitVec(f"eqci_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_http_trim_ows":
        off, length, out_off, out_len = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, out_off, 8, True, obligations, f"trim_oo_0x{st.pc:x}")
        check_mem_access(st, out_len, 8, True, obligations, f"trim_ol_0x{st.pc:x}")
        obligations.append((
            f"trim_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    st.regs[0] == breg.base,
                    z3.ULE(off, off + length),
                    z3.ULE(off + length, breg.length),
                ),
            ),
        ))
        clobber_caller_saved(st, f"trim_{st.steps}")
        oo = z3.BitVec(f"trim_oo_{st.steps}", 64)
        ol = z3.BitVec(f"trim_ol_{st.steps}", 64)
        st.mem = st.mem.store(out_off, oo, 8).store(out_len, ol, 8)
        st.path_conds.append(z3.And(
            z3.UGE(oo, off), z3.ULE(oo, oo + ol), z3.ULE(ol, length), z3.ULE(oo + ol, off + length)
        ))
        return
    if target == "mako_dec_to_u64":
        src, n, out = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out, 8, True, obligations, f"dec_out_0x{st.pc:x}")
        obligations.append((
            f"dec_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _in_buf(src, n, breg)),
        ))
        clobber_caller_saved(st, f"dec_{st.steps}")
        rc = z3.BitVec(f"dec_rc_{st.steps}", 64)
        val = z3.BitVec(f"dec_val_{st.steps}", 64)
        st.mem = st.mem.store(out, val, 8)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_OVERFLOW))
        )
        st.regs[0] = rc
        return
    if target == "mako_http_parse_req_line":
        n, req = st.regs[1], st.regs[2]
        check_mem_access(st, req, _HTTP_REQ_SIZE, True, obligations, f"prl_req_0x{st.pc:x}")
        obligations.append((
            f"prl_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == breg.base, z3.ULE(n, breg.length))),
        ))
        clobber_caller_saved(st, f"prl_{st.steps}")
        rc = z3.BitVec(f"prl_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target in (
        "mako_http_parse_clen_val", "mako_http_parse_auth_val", "mako_http_parse_header_line"
    ):
        off, n, req = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, req, _HTTP_REQ_SIZE, True, obligations, f"ph_req_0x{st.pc:x}")
        obligations.append((
            f"ph_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(st.regs[0] == breg.base, z3.ULE(off, off + n), z3.ULE(off + n, breg.length)),
            ),
        ))
        clobber_caller_saved(st, f"ph_{st.steps}")
        rc = z3.BitVec(f"ph_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(0),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_OVERFLOW),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_http_parse_headers":
        pos, hdr_end, req = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, req, _HTTP_REQ_SIZE, True, obligations, f"phs_req_0x{st.pc:x}")
        obligations.append((
            f"phs_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    st.regs[0] == breg.base,
                    z3.UGE(hdr_end, bv64(4)),
                    z3.ULE(hdr_end, bv64(_HTTP_MAX_HDR)),
                    z3.ULE(hdr_end, breg.length),
                    z3.ULE(pos, hdr_end),
                ),
            ),
        ))
        clobber_caller_saved(st, f"phs_{st.steps}")
        rc = z3.BitVec(f"phs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(0),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_OVERFLOW),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_http_req_zero":
        check_mem_access(st, st.regs[0], _HTTP_REQ_SIZE, True, obligations, f"rz_0x{st.pc:x}")
        clobber_caller_saved(st, f"rz_{st.steps}")
        return
    if target == "mako_http_parse_status_line":
        n, out = st.regs[1], st.regs[2]
        check_mem_access(st, out, 8, True, obligations, f"psl_out_0x{st.pc:x}")
        obligations.append((
            f"psl_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == breg.base, z3.ULE(n, breg.length))),
        ))
        clobber_caller_saved(st, f"psl_{st.steps}")
        rc = z3.BitVec(f"psl_rc_{st.steps}", 64)
        sv = z3.BitVec(f"psl_sv_{st.steps}", 64)
        st.mem = st.mem.store(out, sv, 8)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGE(sv, bv64(100)), z3.ULE(sv, bv64(599))),
            rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 8. mako_http_parse_req_line ---


def _setup_parse_req_line(st: SymState) -> None:
    buf, n, req = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("req", req, bv64(_HTTP_REQ_SIZE), writable=True),
    ])
    st.path_conds.append(_disjoint(buf, n, req, bv64(_HTTP_REQ_SIZE)))


def _post_parse_req_line(e: SymState, r: SymState) -> z3.BoolRef:
    n, req = e.regs[1], e.regs[2]
    m = load_le(r.mem, req + bv64(0), 8)
    po = load_le(r.mem, req + bv64(8), 8)
    pl = load_le(r.mem, req + bv64(16), 8)
    ok_case = z3.And(
        r.regs[0] == bv64(0),
        z3.UGE(m, bv64(1)),
        z3.ULE(m, bv64(4)),
        z3.UGE(pl, bv64(1)),
        z3.ULE(po + pl, n),
    )
    return z3.Or(ok_case, r.regs[0] == bv64(_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_http_parse_req_line",
    setup=_setup_parse_req_line,
    call_handler=_http_call_handler,
    postcond=_post_parse_req_line,
))


# --- 9. mako_http_parse_clen_val ---


def _setup_parse_hdr_line(st: SymState) -> None:
    buf, off, n, req = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    total = off + n
    st.regions.extend([
        MemRegion("buf", buf, total, writable=False),
        MemRegion("req", req, bv64(_HTTP_REQ_SIZE), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(off, total),
        z3.ULE(total, bv64(_HTTP_MAX_HDR)),
        _disjoint(buf, total, req, bv64(_HTTP_REQ_SIZE)),
    ])


register_spec(ProofSpec(
    name="mako_http_parse_clen_val",
    setup=_setup_parse_hdr_line,
    call_handler=_http_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[3] + bv64(_HTTP_CLEN_OFF), 8), bv64(_HTTP_MAX_BODY)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 10. mako_http_parse_auth_val ---


register_spec(ProofSpec(
    name="mako_http_parse_auth_val",
    setup=_setup_parse_hdr_line,
    call_handler=_http_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[3] + bv64(32), 8), bv64(1)),
            z3.ULE(
                load_le(r.mem, e.regs[3] + bv64(24), 8) + load_le(r.mem, e.regs[3] + bv64(32), 8),
                e.regs[1] + e.regs[2],
            ),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 11. mako_http_parse_header_line ---


register_spec(ProofSpec(
    name="mako_http_parse_header_line",
    setup=_setup_parse_hdr_line,
    call_handler=_http_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 12. mako_http_parse_request ---


def _setup_parse_request(st: SymState) -> None:
    buf, n, req = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("req", req, bv64(_HTTP_REQ_SIZE), writable=True),
    ])
    st.path_conds.append(_disjoint(buf, n, req, bv64(_HTTP_REQ_SIZE)))


register_spec(ProofSpec(
    name="mako_http_req_zero",
    setup=lambda st: st.regions.append(
        MemRegion("req", st.regs[0], bv64(_HTTP_REQ_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(off), 8) == bv64(0) for off in range(0, _HTTP_REQ_SIZE, 8)
    ]),
))


def _setup_parse_headers(st: SymState) -> None:
    buf, pos, hdr_end, req = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("buf", buf, hdr_end, writable=False),
        MemRegion("req", req, bv64(_HTTP_REQ_SIZE), writable=True),
    ])
    st.path_conds.extend([
        z3.UGE(hdr_end, bv64(4)),
        z3.ULE(hdr_end, bv64(_HTTP_MAX_HDR)),
        z3.ULE(pos, hdr_end),
        _disjoint(buf, hdr_end, req, bv64(_HTTP_REQ_SIZE)),
    ])


def _inv_parse_headers(e: SymState, st: SymState) -> z3.BoolRef:
    buf, hdr_end, req = e.regs[0], e.regs[2], e.regs[3]
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == buf,
        st.regs[21] == hdr_end,
        st.regs[22] == req,
        st.regs[23] == hdr_end - bv64(2),
        z3.ULE(st.regs[20], hdr_end),
    )


register_spec(ProofSpec(
    name="mako_http_parse_headers",
    setup=_setup_parse_headers,
    call_handler=_http_call_handler,
    loops=(
        LoopInvariant(
            label=".Lhttp_hdrs_loop",
            invariant=_inv_parse_headers,
            variant=lambda e, st: e.regs[2] - st.regs[20],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


def _post_parse_request(e: SymState, r: SymState) -> z3.BoolRef:
    n, req = e.regs[1], e.regs[2]
    bo = load_le(r.mem, req + bv64(_HTTP_BODY_OFF), 8)
    bl = load_le(r.mem, req + bv64(_HTTP_BODY_LEN), 8)
    tl = load_le(r.mem, req + bv64(_HTTP_TOTAL_LEN), 8)
    ok_case = z3.And(
        r.regs[0] == bv64(0),
        z3.UGE(bo, bv64(4)),
        z3.ULE(bo, bv64(_HTTP_MAX_HDR)),
        z3.ULE(bl, bv64(_HTTP_MAX_BODY)),
        tl == bo + bl,
        z3.ULE(tl, n),
    )
    return z3.Or(
        ok_case,
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.regs[0] == bv64(_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_http_parse_request",
    setup=_setup_parse_request,
    call_handler=_http_call_handler,
    postcond=_post_parse_request,
))


# --- 13. mako_http_copy_bytes (resp.S) ---

_K_HTTP_CP = z3.BitVec("k_http_cp", 64)


def _setup_copy_bytes(st: SymState) -> None:
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, n, writable=True),
        MemRegion("src", src, n, writable=False),
    ])
    st.path_conds.append(_disjoint(dst, n, src, n))


def _inv_copy_bytes(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    idx = st.regs[3]
    k = _K_HTTP_CP
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == n,
        z3.ULE(idx, n),
        z3.Implies(z3.ULT(k, n), load_le(st.mem, src + k, 1) == load_le(e.mem, src + k, 1)),
        z3.Implies(z3.ULT(k, idx), load_le(st.mem, dst + k, 1) == load_le(e.mem, src + k, 1)),
    )


register_spec(ProofSpec(
    name="mako_http_copy_bytes",
    setup=_setup_copy_bytes,
    loops=(
        LoopInvariant(
            label=".Lhttp_cp_loop",
            invariant=_inv_copy_bytes,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Implies(
        z3.ULT(_K_HTTP_CP, e.regs[2]),
        load_le(r.mem, e.regs[0] + _K_HTTP_CP, 1) == load_le(e.mem, e.regs[1] + _K_HTTP_CP, 1),
    ),
))


# --- 14. mako_http_status_reason ---


register_spec(ProofSpec(
    name="mako_http_status_reason",
    setup=lambda st: st.regions.append(MemRegion("ptr_out", st.regs[1], bv64(8), writable=True)),
    postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(3)), z3.ULE(r.regs[0], bv64(22))),
))


# --- 15. mako_http_write_response ---


def _setup_write_resp(st: SymState) -> None:
    dst, cap, body, blen = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
    st.regions.extend([
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("body", body, blen, writable=False),
    ])
    st.path_conds.append(_disjoint(dst, cap, body, blen))


def _write_resp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"u64dec_buf_0x{st.pc:x}")
        val = st.regs[0]
        clobber_caller_saved(st, f"u64dec_{st.steps}")
        ln = z3.BitVec(f"u64dec_ln_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(ln, bv64(1)),
            z3.ULE(ln, bv64(8)),
            z3.Implies(z3.And(z3.UGE(val, bv64(100)), z3.ULE(val, bv64(599))), ln == bv64(3)),
        ))
        st.regs[0] = ln
        return
    if target == "mako_http_status_reason":
        out_ptr = st.regs[1]
        check_mem_access(st, out_ptr, 8, True, obligations, f"rsn_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"rsn_{st.steps}")
        rptr = z3.BitVec(f"rsn_ptr_{st.steps}", 64)
        rlen = z3.BitVec(f"rsn_len_{st.steps}", 64)
        st.mem = st.mem.store(out_ptr, rptr, 8)
        st.path_conds.append(z3.And(z3.UGE(rlen, bv64(3)), z3.ULE(rlen, bv64(22))))
        st.regs[0] = rlen
        return
    if target == "mako_http_copy_bytes":
        dst_a, n = st.regs[0], st.regs[2]
        dreg = st.regions[0]
        obligations.append((
            f"cp_dst_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _in_buf(dst_a, n, dreg)),
        ))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_write_resp(e: SymState, r: SymState) -> z3.BoolRef:
    cap, status, blen = e.regs[1], e.regs[2], e.regs[4]
    valid = z3.And(
        z3.UGE(status, bv64(100)),
        z3.ULE(status, bv64(599)),
        z3.ULE(blen, bv64(_HTTP_MAX_BODY)),
    )
    ok_case = z3.And(
        valid,
        z3.UGE(r.regs[0], bv64(94) + blen),
        z3.ULE(r.regs[0], bv64(120) + blen),
        z3.ULE(r.regs[0], cap),
    )
    return z3.Or(
        z3.And(z3.Not(valid), r.regs[0] == bv64(_ERR_INVALID)),
        z3.And(valid, r.regs[0] == bv64(_ERR_BOUNDS)),
        ok_case,
    )


register_spec(ProofSpec(
    name="mako_http_write_response",
    setup=_setup_write_resp,
    call_handler=_write_resp_call_handler,
    postcond=_post_write_resp,
))


# --- 16. mako_http_parse_status_line ---


def _setup_parse_status_line(st: SymState) -> None:
    buf, n, out = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])
    st.path_conds.append(_disjoint(buf, n, out, bv64(8)))


register_spec(ProofSpec(
    name="mako_http_parse_status_line",
    setup=_setup_parse_status_line,
    call_handler=_http_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(100)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(599)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 17. mako_http_parse_response ---


def _setup_parse_resp(st: SymState) -> None:
    buf, n, s_out, bo_out, bl_out = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("s_out", s_out, bv64(8), writable=True),
        MemRegion("bo_out", bo_out, bv64(8), writable=True),
        MemRegion("bl_out", bl_out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(buf, n, s_out, bv64(8)),
        _disjoint(buf, n, bo_out, bv64(8)),
        _disjoint(buf, n, bl_out, bv64(8)),
        _disjoint(s_out, bv64(8), bo_out, bv64(8)),
        _disjoint(s_out, bv64(8), bl_out, bv64(8)),
        _disjoint(bo_out, bv64(8), bl_out, bv64(8)),
    ])


def _post_parse_resp(e: SymState, r: SymState) -> z3.BoolRef:
    n, s_out, bo_out, bl_out = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    sv = load_le(r.mem, s_out, 8)
    bo = load_le(r.mem, bo_out, 8)
    bl = load_le(r.mem, bl_out, 8)
    ok_case = z3.And(
        r.regs[0] == bv64(0),
        z3.UGE(sv, bv64(100)),
        z3.ULE(sv, bv64(599)),
        z3.UGE(bo, bv64(4)),
        z3.ULE(bo, bv64(_HTTP_MAX_HDR)),
        z3.ULE(bl, bv64(_HTTP_MAX_BODY)),
        z3.ULE(bo + bl, n),
    )
    return z3.Or(
        ok_case,
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_OVERFLOW),
        r.regs[0] == bv64(_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_http_parse_response",
    setup=_setup_parse_resp,
    call_handler=_http_call_handler,
    postcond=_post_parse_resp,
))
