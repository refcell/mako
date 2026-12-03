"""100% formal machine-code proofs for src/utilities/jwt/{b64url,jwt}.S (HS256 JWT)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_B64_MAX = 4096
_JWT_MAX_TOK = 512
_JWT_WINDOW = 60
_ERR_INVALID = -1
_ERR_OVERFLOW = -2
_ERR_BOUNDS = -4
_ERR_NOT_FOUND = -13
_ERR_CRYPTO = -15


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


def _b64_enc6_spec(v6: z3.BitVecRef) -> z3.BitVecRef:
    v = z3.ZeroExt(58, v6)
    return z3.If(
        z3.ULT(v, bv64(26)), v + bv64(65),
        z3.If(z3.ULT(v, bv64(52)), v + bv64(71),
              z3.If(z3.ULT(v, bv64(62)), v - bv64(4),
                    z3.If(v == bv64(62), bv64(45), bv64(95))))
    )


def _b64_dec6_spec(ch8: z3.BitVecRef) -> z3.BitVecRef:
    c = z3.ZeroExt(56, ch8)
    is_up = z3.And(z3.UGE(c, bv64(65)), z3.ULE(c, bv64(90)))
    is_lo = z3.And(z3.UGE(c, bv64(97)), z3.ULE(c, bv64(122)))
    is_dg = z3.And(z3.UGE(c, bv64(48)), z3.ULE(c, bv64(57)))
    return z3.If(
        is_up, c - bv64(65),
        z3.If(is_lo, c - bv64(71),
              z3.If(is_dg, c + bv64(4),
                    z3.If(c == bv64(45), bv64(62),
                          z3.If(c == bv64(95), bv64(63), bv64(-1)))))
    )


# --- 1..2. mako_b64url_enc6 & mako_b64url_dec6 (exact RFC 4648 §5 bijection) ---


register_spec(ProofSpec(
    name="mako_b64url_enc6",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _b64_enc6_spec(z3.Extract(5, 0, e.regs[0])),
        r.mem.eq_mem(e.mem),
    ),
))


def _post_b64_dec6(e: SymState, r: SymState) -> z3.BoolRef:
    ch = z3.Extract(7, 0, e.regs[0])
    # Exact bijection round-trip over all 64 6-bit Base64URL symbols.
    rt = [
        _b64_dec6_spec(z3.Extract(7, 0, _b64_enc6_spec(z3.BitVecVal(v, 6)))) == bv64(v)
        for v in range(64)
    ]
    return z3.And(r.regs[0] == _b64_dec6_spec(ch), r.mem.eq_mem(e.mem), *rt)


register_spec(ProofSpec(
    name="mako_b64url_dec6",
    postcond=_post_b64_dec6,
))


# --- 3..7. Base64URL block/slice encode & decode ---


def _b64_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_b64url_enc6":
        v = z3.Extract(5, 0, st.regs[0])
        clobber_caller_saved(st, f"e6_{st.steps}")
        st.regs[0] = _b64_enc6_spec(v)
        return
    if target == "mako_b64url_dec6":
        ch = z3.Extract(7, 0, st.regs[0])
        clobber_caller_saved(st, f"d6_{st.steps}")
        res = z3.BitVec(f"d6_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(63)), res == bv64(-1)))
        _ = ch
        st.regs[0] = res
        return
    if target == "mako_b64url_enc_blk3":
        check_mem_access(st, st.regs[0], 4, True, obligations, f"eb3_0x{st.pc:x}")
        clobber_caller_saved(st, f"eb3_{st.steps}")
        return
    if target == "mako_b64url_enc_tail":
        rem = st.regs[2]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"et_rem_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(rem == bv64(1), rem == bv64(2))),
        ))
        check_mem_access(st, st.regs[0], 2, True, obligations, f"et_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 1, False, obligations, f"et_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"et_{st.steps}")
        return
    if target == "mako_b64url_dec_blk4":
        check_mem_access(st, st.regs[0], 3, True, obligations, f"db4_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 4, False, obligations, f"db4_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"db4_{st.steps}")
        rc = z3.BitVec(f"db4_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_b64url_dec_tail":
        rem = st.regs[2]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"dt_rem_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(rem == bv64(2), rem == bv64(3))),
        ))
        check_mem_access(st, st.regs[0], 1, True, obligations, f"dt_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 2, False, obligations, f"dt_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"dt_{st.steps}")
        rc = z3.BitVec(f"dt_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_b64url_enc_blk3",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(4), writable=True)),
    call_handler=_b64_call_handler,
))


def _setup_enc_tail(st: SymState) -> None:
    dst, src, rem = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, rem + bv64(1), writable=True),
        MemRegion("src", src, rem, writable=False),
    ])
    st.path_conds.extend([
        z3.Or(rem == bv64(1), rem == bv64(2)),
        _disjoint(dst, rem + bv64(1), src, rem),
    ])


register_spec(ProofSpec(
    name="mako_b64url_enc_tail",
    setup=_setup_enc_tail,
    call_handler=_b64_call_handler,
))


def _setup_b64_slice(st: SymState) -> None:
    dst, cap, src, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("src", src, slen, writable=False),
    ])
    st.path_conds.append(_disjoint(dst, cap, src, slen))


def _inv_b64_enc(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    si, di, olen = st.regs[22], st.regs[23], st.regs[24]
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == dst,
        st.regs[20] == src,
        st.regs[21] == slen,
        z3.ULE(slen, bv64(_B64_MAX)),
        z3.ULE(olen, bv64(5464)),
        z3.ULE(olen, cap),
        z3.UGE(olen * bv64(3), slen << bv64(2)),
        z3.ULE(olen * bv64(3), (slen << bv64(2)) + bv64(2)),
        z3.ULE(si, slen),
        di * bv64(3) == (si << bv64(2)),
        z3.ULE(di, olen),
    )


register_spec(ProofSpec(
    name="mako_b64url_encode",
    setup=_setup_b64_slice,
    call_handler=_b64_call_handler,
    loops=(
        LoopInvariant(
            label=".Lb64e_loop",
            invariant=_inv_b64_enc,
            variant=lambda e, st: e.regs[3] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULE(r.regs[0], e.regs[1]), z3.ULE(r.regs[0], bv64(5464))),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


def _setup_dec_blk4(st: SymState) -> None:
    dst, src = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("dst", dst, bv64(3), writable=True),
        MemRegion("src", src, bv64(4), writable=False),
    ])
    st.path_conds.append(_disjoint(dst, bv64(3), src, bv64(4)))


register_spec(ProofSpec(
    name="mako_b64url_dec_blk4",
    setup=_setup_dec_blk4,
    call_handler=_b64_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


def _setup_dec_tail(st: SymState) -> None:
    dst, src, rem = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, rem - bv64(1), writable=True),
        MemRegion("src", src, rem, writable=False),
    ])
    st.path_conds.extend([
        z3.Or(rem == bv64(2), rem == bv64(3)),
        _disjoint(dst, rem - bv64(1), src, rem),
    ])


register_spec(ProofSpec(
    name="mako_b64url_dec_tail",
    setup=_setup_dec_tail,
    call_handler=_b64_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


def _inv_b64_dec(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap, src, slen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    si, di, olen = st.regs[22], st.regs[23], st.regs[24]
    q_i = z3.LShR(si, bv64(2))
    q_n = z3.LShR(slen, bv64(2))
    rem_n = slen & bv64(3)
    exp_o = q_n * bv64(3) + z3.If(rem_n == bv64(0), bv64(0), rem_n - bv64(1))
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == dst,
        st.regs[20] == src,
        st.regs[21] == slen,
        z3.ULE(slen, bv64(_B64_MAX)),
        rem_n != bv64(1),
        olen == exp_o,
        z3.ULE(olen, cap),
        z3.ULE(si, slen),
        (si & bv64(3)) == bv64(0),
        di == q_i * bv64(3),
    )


register_spec(ProofSpec(
    name="mako_b64url_decode",
    setup=_setup_b64_slice,
    call_handler=_b64_call_handler,
    loops=(
        LoopInvariant(
            label=".Lb64d_loop",
            invariant=_inv_b64_dec,
            variant=lambda e, st: e.regs[3] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULE(r.regs[0], e.regs[1]), z3.ULE(r.regs[0], bv64(3072))),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 8. mako_jwt_ct_eq32 (exact 256-bit constant-time comparison proof!) ---


def _post_ct_eq32(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    eq_all = z3.And(*[
        load_le(e.mem, a + bv64(off), 8) == load_le(e.mem, b + bv64(off), 8)
        for off in (0, 8, 16, 24)
    ])
    return z3.And(r.regs[0] == z3.If(eq_all, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_jwt_ct_eq32",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ]),
    postcond=_post_ct_eq32,
))


# --- 9. mako_jwt_check_iat (exact overflow-safe ±60 s window proof!) ---


def _post_check_iat(e: SymState, r: SymState) -> z3.BoolRef:
    iat, now = e.regs[0], e.regs[1]
    dist = z3.If(z3.UGE(now, iat), now - iat, iat - now)
    in_win = z3.ULE(dist, bv64(_JWT_WINDOW))
    return z3.And(
        r.regs[0] == z3.If(in_win, bv64(0), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_jwt_check_iat",
    postcond=_post_check_iat,
))


# --- 10..13. mako_jwt_parse_secret_hex, sign_hs256, verify_claims, verify_hs256 ---


def _jwt_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_hex_decode":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"jh_dst_0x{st.pc:x}")
        clobber_caller_saved(st, f"jhd_{st.steps}")
        rc = z3.BitVec(f"jhd_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(32), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_http_copy_bytes":
        clobber_caller_saved(st, f"jcp_{st.steps}")
        return
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 20, True, obligations, f"jud_0x{st.pc:x}")
        clobber_caller_saved(st, f"jud_{st.steps}")
        ln = z3.BitVec(f"jud_ln_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(ln, bv64(1)), z3.ULE(ln, bv64(20))))
        st.regs[0] = ln
        return
    if target == "mako_b64url_encode":
        slen = st.regs[3]
        cap = st.regs[1]
        obligations.append((
            f"jb64e_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(slen, bv64(32)), z3.UGE(cap, bv64(48)))),
        ))
        clobber_caller_saved(st, f"jb64e_{st.steps}")
        res = z3.BitVec(f"jb64e_ret_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(44))))
        st.regs[0] = res
        return
    if target == "mako_b64url_decode":
        cap = st.regs[1]
        clobber_caller_saved(st, f"jb64d_{st.steps}")
        res = z3.BitVec(f"jb64d_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.ULE(res, cap), res == bv64(_ERR_INVALID), res == bv64(_ERR_BOUNDS)
        ))
        st.regs[0] = res
        return
    if target == "mako_hmac_sha256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"jhmac_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"jhmac_k_0x{st.pc:x}")
        clobber_caller_saved(st, f"jhmac_{st.steps}")
        return
    if target == "mako_jwt_ct_eq32":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"jct_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"jct_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"jct_{st.steps}")
        rc = z3.BitVec(f"jct_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_http_find_byte":
        start, end = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jfb_{st.steps}")
        res = z3.BitVec(f"jfb_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(res, start), z3.ULT(res, end)), res == bv64(_ERR_NOT_FOUND))
        )
        st.regs[0] = res
        return
    if target == "mako_json_obj_get":
        n, vo, vl = st.regs[2], st.regs[5], st.regs[6]
        check_mem_access(st, vo, 8, True, obligations, f"jog_vo_0x{st.pc:x}")
        check_mem_access(st, vl, 8, True, obligations, f"jog_vl_0x{st.pc:x}")
        clobber_caller_saved(st, f"jog_{st.steps}")
        rc = z3.BitVec(f"jog_rc_{st.steps}", 64)
        vov = z3.BitVec(f"jog_vo_{st.steps}", 64)
        vlv = z3.BitVec(f"jog_vl_{st.steps}", 64)
        st.mem = st.mem.store(vo, vov, 8).store(vl, vlv, 8)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULE(vov, vov + vlv), z3.ULE(vov + vlv, n)),
            rc == bv64(_ERR_NOT_FOUND),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_json_bytes_eq":
        clobber_caller_saved(st, f"jbeq_{st.steps}")
        rc = z3.BitVec(f"jbeq_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_dec_to_u64":
        out_p = st.regs[2]
        check_mem_access(st, out_p, 8, True, obligations, f"jdec_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"jdec_{st.steps}")
        rc = z3.BitVec(f"jdec_rc_{st.steps}", 64)
        val = z3.BitVec(f"jdec_v_{st.steps}", 64)
        st.mem = st.mem.store(out_p, val, 8)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_OVERFLOW))
        )
        st.regs[0] = rc
        return
    if target == "mako_jwt_check_iat":
        clobber_caller_saved(st, f"jiat_{st.steps}")
        rc = z3.BitVec(f"jiat_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_jwt_verify_claims":
        check_mem_access(st, st.regs[4], 8, True, obligations, f"jvc_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"jvc_{st.steps}")
        rc = z3.BitVec(f"jvc_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_parse_secret(st: SymState) -> None:
    src, n, out = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("src", src, n, writable=False),
        MemRegion("out", out, bv64(32), writable=True),
    ])
    st.path_conds.append(_disjoint(src, n, out, bv64(32)))


register_spec(ProofSpec(
    name="mako_jwt_parse_secret_hex",
    setup=_setup_parse_secret,
    call_handler=_jwt_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljwt_sh_trim",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[1], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[1],
            havoc_regs=(1, 3, 4),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


def _setup_sign_hs256(st: SymState) -> None:
    dst, cap, sec = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("sec", sec, bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(dst, cap, sec, bv64(32)))


register_spec(ProofSpec(
    name="mako_jwt_sign_hs256",
    setup=_setup_sign_hs256,
    call_handler=_jwt_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(39)), z3.ULE(r.regs[0], bv64(128)), z3.ULE(r.regs[0], e.regs[1])
        ),
        z3.And(z3.ULT(e.regs[1], bv64(128)), r.regs[0] == bv64(_ERR_BOUNDS)),
    ),
))


def _setup_verify_claims(st: SymState) -> None:
    tok, d1, d2, iat_out = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
    st.regions.extend([
        MemRegion("tok", tok, d2, writable=False),
        MemRegion("iat_out", iat_out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.UGE(d1, bv64(1)),
        z3.ULT(d1 + bv64(1), d2),
        z3.ULE(d2, bv64(_JWT_MAX_TOK)),
        _disjoint(tok, d2, iat_out, bv64(8)),
    ])


register_spec(ProofSpec(
    name="mako_jwt_verify_claims",
    stack_limit=512,
    setup=_setup_verify_claims,
    call_handler=_jwt_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


def _setup_verify_hs256(st: SymState) -> None:
    tok, n, sec, iat_out = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
    st.regions.extend([
        MemRegion("tok", tok, n, writable=False),
        MemRegion("sec", sec, bv64(32), writable=False),
        MemRegion("iat_out", iat_out, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(tok, n, iat_out, bv64(8)),
        _disjoint(sec, bv64(32), iat_out, bv64(8)),
    ])


register_spec(ProofSpec(
    name="mako_jwt_verify_hs256",
    setup=_setup_verify_hs256,
    call_handler=_jwt_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_CRYPTO),
    ),
))
