"""100% formal machine-code proofs for src/utilities/json/{lex,parse,write}.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_TOK_SIZE = 24
_W_SIZE = 24
_MAX_DEPTH = 32
_ERR_INVALID = -1
_ERR_OVERFLOW = -2
_ERR_BOUNDS = -4
_ERR_NOT_FOUND = -13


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


def _in_buf(ptr: z3.BitVecRef, n: z3.BitVecRef, breg: MemRegion) -> z3.BoolRef:
    return z3.And(
        z3.UGE(ptr, breg.base),
        z3.ULE(n, breg.length),
        z3.ULE(ptr - breg.base, breg.length - n),
    )


def _pos_ok(buf_r: z3.BitVecRef, pos: z3.BitVecRef, n: z3.BitVecRef, breg: MemRegion) -> z3.BoolRef:
    return z3.And(buf_r == breg.base, z3.ULE(pos, n), z3.ULE(n, breg.length))


# --- 1. mako_json_skip_ws ---


def _setup_buf_pos_len(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False))
    st.path_conds.extend([z3.ULE(st.regs[1], st.regs[2]), z3.ULE(st.regs[2], bv64(1 << 60))])


register_spec(ProofSpec(
    name="mako_json_skip_ws",
    setup=_setup_buf_pos_len,
    loops=(
        LoopInvariant(
            label=".Ljs_ws_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[2] == e.regs[2],
                z3.UGE(st.regs[1], e.regs[1]),
                z3.ULE(st.regs[1], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[1],
            havoc_regs=(1, 3),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], e.regs[1]),
        z3.ULE(r.regs[0], e.regs[2]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_json_punct_kind ---


def _post_punct_kind(e: SymState, r: SymState) -> z3.BoolRef:
    ch = z3.Extract(7, 0, e.regs[0])
    exp = z3.If(
        ch == z3.BitVecVal(123, 8), bv64(1),
        z3.If(ch == z3.BitVecVal(125, 8), bv64(2),
              z3.If(ch == z3.BitVecVal(91, 8), bv64(3),
                    z3.If(ch == z3.BitVecVal(93, 8), bv64(4),
                          z3.If(ch == z3.BitVecVal(58, 8), bv64(5),
                                z3.If(ch == z3.BitVecVal(44, 8), bv64(6), bv64(0))))))
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_json_punct_kind",
    postcond=_post_punct_kind,
))


# --- 3. mako_json_check_u4 ---


register_spec(ProofSpec(
    name="mako_json_check_u4",
    setup=_setup_buf_pos_len,
    loops=(
        LoopInvariant(
            label=".Ljs_u4_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[1] + bv64(4),
                z3.ULE(e.regs[1], st.regs[3]),
                z3.ULE(st.regs[3], e.regs[2]),
                z3.UGE(st.regs[4], e.regs[1]),
                z3.ULE(st.regs[4], st.regs[3]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(
                r.regs[0] == e.regs[1] + bv64(4),
                z3.ULE(e.regs[1], r.regs[0]),
                z3.ULE(r.regs[0], e.regs[2]),
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_json_scan_string ---


def _setup_scan_out(st: SymState) -> None:
    buf, pos, n, out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        _disjoint(buf, n, out, bv64(8)),
    ])


def _str_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_json_check_u4":
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    breg = st.regions[0]
    pos, n = st.regs[1], st.regs[2]
    obligations.append((
        f"u4_bounds_0x{st.pc:x}",
        z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
    ))
    clobber_caller_saved(st, f"u4_{st.steps}")
    res = z3.BitVec(f"u4_ret_{st.steps}", 64)
    st.path_conds.append(z3.Or(
        z3.And(res == pos + bv64(4), z3.ULE(pos, res), z3.ULE(res, n)),
        res == bv64(_ERR_INVALID),
    ))
    st.regs[0] = res


def _inv_scan_str(e: SymState, st: SymState) -> z3.BoolRef:
    buf, pos, n, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    return z3.And(
        _saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == buf,
        st.regs[20] == n,
        st.regs[21] == out,
        z3.ULT(pos, n),
        z3.UGE(st.regs[22], pos + bv64(1)),
        z3.ULE(st.regs[22], n),
    )


def _post_scan_str(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, out = e.regs[1], e.regs[2], e.regs[3]
    ev = load_le(r.mem, out, 8)
    ok_case = z3.And(
        r.regs[0] == bv64(0),
        z3.ULE(pos + bv64(2), ev),
        z3.ULT(pos, ev),
        z3.ULE(ev, n),
    )
    return z3.Or(ok_case, r.regs[0] == bv64(_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_json_scan_string",
    setup=_setup_scan_out,
    call_handler=_str_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljs_str_loop",
            invariant=_inv_scan_str,
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 4, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_scan_str,
))


# --- 5. mako_json_scan_number ---


def _inv_scan_num(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULT(e.regs[1], st.regs[4]),
        z3.ULE(st.regs[4], e.regs[2]),
        st.mem.eq_mem(e.mem),
    )


def _post_scan_num(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, out = e.regs[1], e.regs[2], e.regs[3]
    ev = load_le(r.mem, out, 8)
    ok_case = z3.And(r.regs[0] == bv64(0), z3.ULT(pos, ev), z3.ULE(ev, n))
    return z3.Or(ok_case, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)))


register_spec(ProofSpec(
    name="mako_json_scan_number",
    setup=_setup_scan_out,
    loops=(
        LoopInvariant(
            label=".Ljs_num_digs",
            invariant=_inv_scan_num,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6),
        ),
        LoopInvariant(
            label=".Ljs_num_fdigs",
            invariant=_inv_scan_num,
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6),
        ),
    ),
    postcond=_post_scan_num,
))


# --- 6. mako_json_scan_lit ---


def _post_scan_lit(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, kout = e.regs[1], e.regs[2], e.regs[3]
    k = load_le(r.mem, kout, 8)
    ok_case = z3.And(
        z3.ULT(pos, r.regs[0]),
        z3.ULE(r.regs[0], n),
        z3.Or(k == bv64(9), k == bv64(10), k == bv64(11)),
    )
    return z3.Or(ok_case, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)))


register_spec(ProofSpec(
    name="mako_json_scan_lit",
    setup=_setup_scan_out,
    postcond=_post_scan_lit,
))


# --- Shared compositional call handler for JSON lexer/parser ---


def _json_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    breg = st.regions[0]
    if target == "mako_json_peek_byte":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"pkb_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"pkb_{st.steps}")
        ch = z3.BitVec(f"pkb_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.ULT(pos, n), z3.ULE(ch, bv64(255))),
            z3.And(pos == n, ch == bv64(-1)),
        ))
        st.regs[0] = ch
        return
    if target == "mako_json_punct_kind":
        clobber_caller_saved(st, f"pk_{st.steps}")
        k = z3.BitVec(f"pk_ret_{st.steps}", 64)
        st.path_conds.append(z3.ULE(k, bv64(6)))
        st.regs[0] = k
        return
    if target == "mako_json_skip_ws":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"ws_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"ws_{st.steps}")
        res = z3.BitVec(f"ws_ret_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, pos), z3.ULE(res, n)))
        st.regs[0] = res
        return
    if target in ("mako_json_scan_string", "mako_json_scan_number"):
        pos, n, out = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, out, 8, True, obligations, f"sc_out_0x{st.pc:x}")
        obligations.append((
            f"sc_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"sc_{st.steps}")
        rc = z3.BitVec(f"sc_rc_{st.steps}", 64)
        ev = z3.BitVec(f"sc_ev_{st.steps}", 64)
        st.mem = st.mem.store(out, ev, 8)
        min_adv = bv64(2) if target == "mako_json_scan_string" else bv64(1)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULT(pos, ev), z3.ULE(pos + min_adv, ev), z3.ULE(ev, n)),
            rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    if target == "mako_json_scan_lit":
        pos, n, kout = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, kout, 8, True, obligations, f"lit_out_0x{st.pc:x}")
        obligations.append((
            f"lit_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"lit_{st.steps}")
        res = z3.BitVec(f"lit_ret_{st.steps}", 64)
        k = z3.BitVec(f"lit_k_{st.steps}", 64)
        st.mem = st.mem.store(kout, k, 8)
        lit_k = z3.Or(k == bv64(9), k == bv64(10), k == bv64(11))
        st.path_conds.append(z3.Or(
            z3.And(z3.ULT(pos, res), z3.ULE(res, n), lit_k),
            res == bv64(_ERR_INVALID),
        ))
        st.regs[0] = res
        return
    if target == "mako_json_next_tok":
        pos, n, tok = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, tok, _TOK_SIZE, True, obligations, f"nt_tok_0x{st.pc:x}")
        obligations.append((
            f"nt_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"nt_{st.steps}")
        res = z3.BitVec(f"nt_ret_{st.steps}", 64)
        k = z3.BitVec(f"nt_k_{st.steps}", 64)
        off = z3.BitVec(f"nt_off_{st.steps}", 64)
        ln = z3.BitVec(f"nt_len_{st.steps}", 64)
        st.mem = (
            st.mem.store(tok + bv64(0), k, 8)
            .store(tok + bv64(8), off, 8)
            .store(tok + bv64(16), ln, 8)
        )
        st.path_conds.append(z3.Or(
            z3.And(k == bv64(0), res == n),
            z3.And(
                z3.UGE(k, bv64(1)),
                z3.ULE(k, bv64(11)),
                z3.ULT(pos, res),
                z3.ULE(res, n),
                z3.ULE(off, off + ln),
                z3.ULE(off + ln, n),
            ),
            res == bv64(_ERR_INVALID),
        ))
        st.regs[0] = res
        return
    if target == "mako_json_step_after_val":
        st_p, dp_p, stk = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, st_p, 8, True, obligations, f"sav_st_0x{st.pc:x}")
        check_mem_access(st, dp_p, 8, True, obligations, f"sav_dp_0x{st.pc:x}")
        check_mem_access(st, stk, _MAX_DEPTH, False, obligations, f"sav_stk_0x{st.pc:x}")
        clobber_caller_saved(st, f"sav_{st.steps}")
        rc = z3.BitVec(f"sav_rc_{st.steps}", 64)
        nst = z3.BitVec(f"sav_nst_{st.steps}", 64)
        ndp = z3.BitVec(f"sav_ndp_{st.steps}", 64)
        st.mem = st.mem.store(st_p, nst, 8).store(dp_p, ndp, 8)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULE(nst, bv64(5)), z3.ULE(ndp, bv64(_MAX_DEPTH))),
            z3.And(rc == bv64(1), ndp == bv64(0)),
            rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    if target == "mako_json_skip_step":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"ss_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ss_dp_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _MAX_DEPTH, True, obligations, f"ss_stk_0x{st.pc:x}")
        clobber_caller_saved(st, f"ss_{st.steps}")
        rc = z3.BitVec(f"ss_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS))
        )
        st.regs[0] = rc
        return
    if target == "mako_json_skip_value":
        pos, n = st.regs[1], st.regs[2]
        obligations.append((
            f"sv_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"sv_{st.steps}")
        res = z3.BitVec(f"sv_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.ULT(pos, res), z3.ULE(res, n)),
            res == bv64(_ERR_INVALID),
            res == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = res
        return
    if target == "mako_json_bytes_eq":
        a, b, n = st.regs[0], st.regs[1], st.regs[2]
        kreg = st.regions[1]
        obligations.append((
            f"beq_bounds_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(_in_buf(a, n, breg), _in_buf(b, n, kreg))),
        ))
        clobber_caller_saved(st, f"beq_{st.steps}")
        res = z3.BitVec(f"beq_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_json_obj_step":
        pos, n, vo, vl, np_out = st.regs[1], st.regs[2], st.regs[5], st.regs[6], st.regs[7]
        check_mem_access(st, vo, 8, True, obligations, f"os_vo_0x{st.pc:x}")
        check_mem_access(st, vl, 8, True, obligations, f"os_vl_0x{st.pc:x}")
        check_mem_access(st, np_out, 8, True, obligations, f"os_np_0x{st.pc:x}")
        obligations.append((
            f"os_bounds_0x{st.pc:x}",
            z3.Implies(pcond, _pos_ok(st.regs[0], pos, n, breg)),
        ))
        clobber_caller_saved(st, f"os_{st.steps}")
        rc = z3.BitVec(f"os_rc_{st.steps}", 64)
        npv = z3.BitVec(f"os_np_{st.steps}", 64)
        vov = z3.BitVec(f"os_vo_{st.steps}", 64)
        vlv = z3.BitVec(f"os_vl_{st.steps}", 64)
        st.mem = st.mem.store(np_out, npv, 8)
        st.path_conds.append(z3.Or(
            rc == bv64(1),
            z3.And(rc == bv64(0), z3.ULT(pos, npv), z3.ULE(npv, n)),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 7. mako_json_next_tok ---


register_spec(ProofSpec(
    name="mako_json_peek_byte",
    setup=_setup_buf_pos_len,
    postcond=lambda e, r: z3.And(
        z3.If(
            z3.ULT(e.regs[1], e.regs[2]),
            r.regs[0] == z3.ZeroExt(56, load_le(e.mem, e.regs[0] + e.regs[1], 1)),
            r.regs[0] == bv64(-1),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


def _setup_next_tok(st: SymState) -> None:
    buf, pos, n, tok = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("tok", tok, bv64(_TOK_SIZE), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        z3.ULE(n, bv64(1 << 60)),
        _disjoint(buf, n, tok, bv64(_TOK_SIZE)),
    ])


def _post_next_tok(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, tok = e.regs[1], e.regs[2], e.regs[3]
    k = load_le(r.mem, tok + bv64(0), 8)
    off = load_le(r.mem, tok + bv64(8), 8)
    ln = load_le(r.mem, tok + bv64(16), 8)
    eof_case = z3.And(k == bv64(0), r.regs[0] == n)
    tok_case = z3.And(
        z3.UGE(k, bv64(1)),
        z3.ULE(k, bv64(11)),
        z3.ULT(pos, r.regs[0]),
        z3.ULE(r.regs[0], n),
        z3.ULE(off, off + ln),
        z3.ULE(off + ln, n),
    )
    return z3.Or(eof_case, tok_case, r.regs[0] == bv64(_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_json_next_tok",
    setup=_setup_next_tok,
    call_handler=_json_call_handler,
    postcond=_post_next_tok,
))


# --- 8. mako_json_parse_hex_u64 ---


def _setup_hex_u64(st: SymState) -> None:
    src, n, out = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("src", src, n, writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])
    st.path_conds.append(_disjoint(src, n, out, bv64(8)))


register_spec(ProofSpec(
    name="mako_json_parse_hex_u64",
    setup=_setup_hex_u64,
    loops=(
        LoopInvariant(
            label=".Ljs_hq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[12] == bv64(_ERR_INVALID),
                z3.UGE(e.regs[1], bv64(3)),
                z3.ULE(e.regs[1], bv64(18)),
                z3.UGE(st.regs[5], bv64(2)),
                z3.ULE(st.regs[5], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.UGE(e.regs[1], bv64(3)), z3.ULE(e.regs[1], bv64(18))),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.And(r.regs[0] == bv64(_ERR_OVERFLOW), z3.UGT(e.regs[1], bv64(18))),
    ),
))


# --- 9. mako_json_bytes_eq (parse.S) ---

_K_BEQ = z3.BitVec("k_json_beq", 64)


def _post_bytes_eq(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, n = e.regs[0], e.regs[1], e.regs[2]
    yes = z3.And(
        r.regs[0] == bv64(1),
        z3.Implies(
            z3.ULT(_K_BEQ, n), load_le(e.mem, a + _K_BEQ, 1) == load_le(e.mem, b + _K_BEQ, 1)
        ),
    )
    no = z3.And(
        r.regs[0] == bv64(0),
        z3.ULT(r.regs[3], n),
        load_le(e.mem, a + r.regs[3], 1) != load_le(e.mem, b + r.regs[3], 1),
    )
    return z3.And(z3.Or(yes, no), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_json_bytes_eq",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Ljs_beq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
                z3.Implies(
                    z3.ULT(_K_BEQ, st.regs[3]),
                    load_le(e.mem, e.regs[0] + _K_BEQ, 1) == load_le(e.mem, e.regs[1] + _K_BEQ, 1),
                ),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=_post_bytes_eq,
))


# --- 10..11. mako_json_step_after_val & mako_json_skip_step ---

_SS_ST = z3.BitVec("ss_state_0", 64)
_SS_DP = z3.BitVec("ss_depth_0", 64)


def _setup_skip_step(st: SymState) -> None:
    st_p, dp_p, stk = st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("st", st_p, bv64(8), writable=True),
        MemRegion("dp", dp_p, bv64(8), writable=True),
        MemRegion("stk", stk, bv64(_MAX_DEPTH), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(_SS_ST, bv64(5)),
        z3.ULE(_SS_DP, bv64(_MAX_DEPTH)),
        _disjoint(st_p, bv64(8), dp_p, bv64(8)),
        _disjoint(st_p, bv64(8), stk, bv64(_MAX_DEPTH)),
        _disjoint(dp_p, bv64(8), stk, bv64(_MAX_DEPTH)),
    ])


register_spec(ProofSpec(
    name="mako_json_step_after_val",
    setup=_setup_skip_step,
    precond=lambda st: load_le(st.mem, st.regs[2], 8) == _SS_DP,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(5)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(_MAX_DEPTH)),
        ),
        z3.And(r.regs[0] == bv64(1), load_le(r.mem, e.regs[2], 8) == bv64(0)),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


register_spec(ProofSpec(
    name="mako_json_skip_step",
    setup=_setup_skip_step,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[1], 8) == _SS_ST,
        load_le(st.mem, st.regs[2], 8) == _SS_DP,
    ),
    call_handler=_json_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(5)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(_MAX_DEPTH)),
        ),
        z3.And(r.regs[0] == bv64(1), load_le(r.mem, e.regs[2], 8) == bv64(0)),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 12. mako_json_skip_value ---


def _inv_skip_val(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 128, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[21] == e.regs[2],
        z3.UGE(st.regs[20], e.regs[1]),
        z3.ULE(st.regs[20], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_json_skip_value",
    setup=_setup_buf_pos_len,
    call_handler=_json_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljs_sv_loop",
            invariant=_inv_skip_val,
            variant=lambda e, st: e.regs[2] - st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULT(e.regs[1], r.regs[0]), z3.ULE(r.regs[0], e.regs[2])),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 13..14. mako_json_obj_step & mako_json_obj_get ---


def _setup_obj_step(st: SymState) -> None:
    buf, pos, n, key, klen, vo, vl, np_out = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3],
        st.regs[4], st.regs[5], st.regs[6], st.regs[7],
    )
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("key", key, klen, writable=False),
        MemRegion("vo", vo, bv64(8), writable=True),
        MemRegion("vl", vl, bv64(8), writable=True),
        MemRegion("np", np_out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        z3.ULE(n, bv64(1 << 60)),
        _disjoint(buf, n, vo, bv64(8)),
        _disjoint(buf, n, vl, bv64(8)),
        _disjoint(buf, n, np_out, bv64(8)),
        _disjoint(vo, bv64(8), vl, bv64(8)),
        _disjoint(vo, bv64(8), np_out, bv64(8)),
        _disjoint(vl, bv64(8), np_out, bv64(8)),
    ])


def _post_obj_step(e: SymState, r: SymState) -> z3.BoolRef:
    pos, n, vo, vl, np_out = e.regs[1], e.regs[2], e.regs[5], e.regs[6], e.regs[7]
    v_off = load_le(r.mem, vo, 8)
    v_len = load_le(r.mem, vl, 8)
    npv = load_le(r.mem, np_out, 8)
    matched = z3.And(
        r.regs[0] == bv64(1),
        z3.UGE(v_len, bv64(1)),
        z3.ULE(v_off, v_off + v_len),
        z3.ULE(v_off + v_len, n),
    )
    skipped = z3.And(r.regs[0] == bv64(0), z3.ULT(pos, npv), z3.ULE(npv, n))
    return z3.Or(matched, skipped, r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_BOUNDS))


register_spec(ProofSpec(
    name="mako_json_obj_step",
    setup=_setup_obj_step,
    call_handler=_json_call_handler,
    postcond=_post_obj_step,
))


def _setup_obj_get(st: SymState) -> None:
    buf, pos, n, key, klen, vo, vl = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
    )
    st.regions.extend([
        MemRegion("buf", buf, n, writable=False),
        MemRegion("key", key, klen, writable=False),
        MemRegion("vo", vo, bv64(8), writable=True),
        MemRegion("vl", vl, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(pos, n),
        z3.ULE(n, bv64(1 << 60)),
        _disjoint(buf, n, vo, bv64(8)),
        _disjoint(buf, n, vl, bv64(8)),
        _disjoint(vo, bv64(8), vl, bv64(8)),
    ])


def _inv_obj_get(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[2],
        st.regs[21] == e.regs[3],
        st.regs[22] == e.regs[4],
        st.regs[23] == e.regs[5],
        st.regs[24] == e.regs[6],
        z3.UGE(st.regs[25], e.regs[1]),
        z3.ULE(st.regs[25], e.regs[2]),
    )


def _post_obj_get(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_json_obj_get",
    setup=_setup_obj_get,
    call_handler=_json_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljs_og_loop",
            invariant=_inv_obj_get,
            variant=lambda e, st: e.regs[2] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_obj_get,
))


# --- 15..20. JSON Writer (write.S) ---

_JW_BUF = z3.BitVec("jw_buf_0", 64)
_JW_CAP = z3.BitVec("jw_cap_0", 64)
_JW_LEN = z3.BitVec("jw_len_0", 64)
_K_JW = z3.BitVec("k_jw_raw", 64)


register_spec(ProofSpec(
    name="mako_json_w_init",
    setup=lambda st: st.regions.append(MemRegion("w", st.regs[0], bv64(_W_SIZE), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
    ),
))


def _setup_jw_byte(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("w", w, bv64(_W_SIZE), writable=True),
        MemRegion("buf", _JW_BUF, _JW_CAP, writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(_JW_CAP, bv64(1 << 30)),
        z3.ULE(_JW_LEN, _JW_CAP),
        _disjoint(w, bv64(_W_SIZE), _JW_BUF, _JW_CAP),
    ])


def _pre_jw(st: SymState) -> z3.BoolRef:
    w = st.regs[0]
    return z3.And(
        load_le(st.mem, w + bv64(0), 8) == _JW_BUF,
        load_le(st.mem, w + bv64(8), 8) == _JW_CAP,
        load_le(st.mem, w + bv64(16), 8) == _JW_LEN,
    )


register_spec(ProofSpec(
    name="mako_json_w_byte",
    setup=_setup_jw_byte,
    precond=_pre_jw,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.ULT(_JW_LEN, _JW_CAP),
            r.regs[0] == bv64(0),
            load_le(
                r.mem, load_le(e.mem, e.regs[0], 8) + load_le(e.mem, e.regs[0] + bv64(16), 8), 1
            ) == z3.Extract(7, 0, e.regs[1]),
            load_le(r.mem, e.regs[0] + bv64(16), 8) == _JW_LEN + bv64(1),
        ),
        z3.And(_JW_LEN == _JW_CAP, r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
    ),
))


def _setup_jw_raw(st: SymState) -> None:
    w, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("w", w, bv64(_W_SIZE), writable=True),
        MemRegion("buf", _JW_BUF, _JW_CAP, writable=True),
        MemRegion("src", src, n, writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(_JW_CAP, bv64(1 << 30)),
        z3.ULE(_JW_LEN, _JW_CAP),
        _disjoint(w, bv64(_W_SIZE), _JW_BUF, _JW_CAP),
        _disjoint(w, bv64(_W_SIZE), src, n),
        _disjoint(_JW_BUF, _JW_CAP, src, n),
    ])


def _jw_raw_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_http_copy_bytes":
        raise AssertionError(f"unexpected call target {target}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst_a, src_a, n = st.regs[0], st.regs[1], st.regs[2]
    breg, sreg = st.regions[1], st.regions[2]
    obligations.append((
        f"jwr_cp_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(_in_buf(dst_a, n, breg), _in_buf(src_a, n, sreg))),
    ))
    clobber_caller_saved(st, f"jwrcp_{st.steps}")


register_spec(ProofSpec(
    name="mako_json_w_raw",
    setup=_setup_jw_raw,
    precond=_pre_jw,
    call_handler=_jw_raw_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.ULE(e.regs[2], _JW_CAP - _JW_LEN),
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(16), 8) == _JW_LEN + e.regs[2],
        ),
        z3.And(z3.UGT(e.regs[2], _JW_CAP - _JW_LEN), r.regs[0] == bv64(_ERR_BOUNDS)),
    ),
))


def _jw_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_w_byte":
        check_mem_access(st, st.regs[0], _W_SIZE, True, obligations, f"jwb_0x{st.pc:x}")
        clobber_caller_saved(st, f"jwb_{st.steps}")
        rc = z3.BitVec(f"jwb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_json_w_raw":
        check_mem_access(st, st.regs[0], _W_SIZE, True, obligations, f"jwr_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"jwr_{st.steps}")
        rc = z3.BitVec(f"jwr_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"jwd_buf_0x{st.pc:x}")
        clobber_caller_saved(st, f"jwd_{st.steps}")
        ln = z3.BitVec(f"jwd_ln_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(20))))
        st.regs[0] = ln
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"jwh_buf_0x{st.pc:x}")
        clobber_caller_saved(st, f"jwh_{st.steps}")
        st.regs[0] = bv64(16)
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_jw_str(st: SymState) -> None:
    w, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("w", w, bv64(_W_SIZE), writable=True),
        MemRegion("src", src, n, writable=False),
    ])
    st.path_conds.append(_disjoint(w, bv64(_W_SIZE), src, n))


register_spec(ProofSpec(
    name="mako_json_w_str",
    setup=_setup_jw_str,
    call_handler=_jw_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljw_s_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


register_spec(ProofSpec(
    name="mako_json_w_u64",
    setup=lambda st: st.regions.append(MemRegion("w", st.regs[0], bv64(_W_SIZE), writable=True)),
    call_handler=_jw_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


register_spec(ProofSpec(
    name="mako_json_w_hex_u64",
    setup=lambda st: st.regions.append(MemRegion("w", st.regs[0], bv64(_W_SIZE), writable=True)),
    call_handler=_jw_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljw_hq_cp",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 80, (19, 20)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[3], bv64(15)),
                st.regs[4] == bv64(16) - st.regs[3],
                z3.ULE(st.regs[5], st.regs[4]),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[5],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))
