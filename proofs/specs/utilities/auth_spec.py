"""100% formal machine-code proofs for src/utilities/http/auth.S."""

from typing import List, Sequence, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_BOUNDS = -4
_MAKO_ERR_FULL = -14
_MAKO_ERR_UNSUPPORTED = -16

_AUTH_SCHEME_NONE = 0
_AUTH_SCHEME_BEARER = 1
_AUTH_SCHEME_BASIC = 2
_AUTH_SCHEME_APIKEY = 3

_AUTH_MAX_HDR = 1024
_AUTH_MAX_TOK = 512
_AUTH_MAX_CRED = 512
_AUTH_MAX_REALM = 128
_AUTH_MAX_KEYS = 16

_AUTH_HDR_SCHEME = 0
_AUTH_HDR_PARAM_PTR = 8
_AUTH_HDR_PARAM_LEN = 16
_AUTH_HDR_SIZE = 32

_AUTH_KR_COUNT = 0
_AUTH_KR_SLOTS = 16
_AUTH_SLOT_SIZE = 40
_AUTH_KR_SIZE = 656

_BUF_A = 0x30000000
_BUF_B = 0x31000000
_DST_BASE = 0x32000000
_OUT1_BASE = 0x33000000
_OUT2_BASE = 0x34000000
_OUT3_BASE = 0x35000000
_HDR_BASE = 0x36000000
_KR_BASE = 0x37000000
_CAP = 2048


def _in_set(v: z3.BitVecRef, vals: Sequence[int]) -> z3.BoolRef:
    return z3.Or(*(v == bv64(c) for c in vals))


def _bool01(v: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(v == bv64(0), v == bv64(1))


def _saved_ok(st: SymState, e: SymState, pairs: Sequence[Tuple[int, int]]) -> List[z3.BoolRef]:
    return [load_le(st.mem, st.sp + bv64(off), 8) == e.regs[r] for r, off in pairs]


def _check_slice(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    write: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    ok_list: List[z3.BoolRef] = []
    for reg in st.regions:
        if write and not reg.writable:
            continue
        ok_list.append(
            z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            )
        )
    ok_list.append(
        z3.And(
            z3.UGE(ptr, st.stack_top - bv64(st.stack_limit)),
            z3.ULE(length, bv64(st.stack_limit)),
            z3.ULE(ptr - (st.stack_top - bv64(st.stack_limit)), bv64(st.stack_limit) - length),
        )
    )
    cond = z3.Or(length == bv64(0), *ok_list)
    obs.append((f"{tag}_slice", z3.Implies(pcond, cond)))


def _auth_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_auth_b64_dec_char":
        rv = z3.BitVec(f"bdc_{tag}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, bv64(63)), rv == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_b64_emit_quad":
        dst, dst_rem, wout = st.regs[5], st.regs[6], st.regs[7]
        nout = st.regs[4]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"{tag}_n",
            z3.Implies(pcond, z3.And(z3.UGE(nout, bv64(1)), z3.ULE(nout, bv64(3)))),
        ))
        check_mem_access(st, wout, 8, True, obs, f"{tag}_wout")
        _check_slice(st, dst, dst_rem, True, obs, f"{tag}_dst")
        rv = z3.BitVec(f"eq_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_BOUNDS)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_b64_dec_quad":
        src, dst, dst_rem, wout = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        check_mem_access(st, src, 4, False, obs, f"{tag}_src")
        _check_slice(st, dst, dst_rem, True, obs, f"{tag}_dst")
        check_mem_access(st, wout, 8, True, obs, f"{tag}_wout")
        rv = z3.BitVec(f"dq_{tag}", 64)
        wn = z3.BitVec(f"dqn_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And(z3.UGE(wn, bv64(1)), z3.ULE(wn, bv64(3)), z3.ULE(wn, dst_rem)),
                ),
            )
        )
        st.mem = st.mem.store(wout, wn, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_b64_encode":
        src, slen, dst, dcap, out_len = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _check_slice(st, src, slen, False, obs, f"{tag}_src")
        _check_slice(st, dst, dcap, True, obs, f"{tag}_dst")
        check_mem_access(st, out_len, 8, True, obs, f"{tag}_olen")
        rv = z3.BitVec(f"be_{tag}", 64)
        ol = z3.BitVec(f"beo_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_BOUNDS)),
                z3.Implies(rv == bv64(_MAKO_OK), z3.ULE(ol, dcap)),
            )
        )
        st.mem = st.mem.store(out_len, ol, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_b64_decode":
        src, slen, dst, dcap, out_len = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _check_slice(st, src, slen, False, obs, f"{tag}_src")
        _check_slice(st, dst, dcap, True, obs, f"{tag}_dst")
        check_mem_access(st, out_len, 8, True, obs, f"{tag}_olen")
        rv = z3.BitVec(f"bd_{tag}", 64)
        ol = z3.BitVec(f"bdo_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
                z3.Implies(rv == bv64(_MAKO_OK), z3.ULE(ol, dcap)),
            )
        )
        st.mem = st.mem.store(out_len, ol, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_http_no_ctl", "mako_auth_valid_token", "mako_auth_valid_realm"):
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_p")
        rv = z3.BitVec(f"chk_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_valid_cred":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_p")
        rv = z3.BitVec(f"vc_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_find_colon":
        plen = st.regs[1]
        _check_slice(st, st.regs[0], plen, False, obs, f"{tag}_p")
        rv = z3.BitVec(f"fc_{tag}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, plen), rv == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_ascii_ieq":
        _check_slice(st, st.regs[0], st.regs[2], False, obs, f"{tag}_a")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_b")
        rv = z3.BitVec(f"ieq_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_ct_eq":
        _check_slice(st, st.regs[0], st.regs[1], False, obs, f"{tag}_a")
        _check_slice(st, st.regs[2], st.regs[3], False, obs, f"{tag}_b")
        rv = z3.BitVec(f"ct_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_trim_bounds":
        p, plen, s_out, t_out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, p, plen, False, obs, f"{tag}_p")
        check_mem_access(st, s_out, 8, True, obs, f"{tag}_so")
        check_mem_access(st, t_out, 8, True, obs, f"{tag}_to")
        s = z3.BitVec(f"ts_{tag}", 64)
        tl = z3.BitVec(f"tl_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(s, plen), z3.ULE(tl, plen), z3.ULE(s + tl, plen)))
        st.mem = st.mem.store(s_out, s, 8)
        st.mem = st.mem.store(t_out, tl, 8)
        clobber_caller_saved(st, tag)
        return
    if target == "mako_auth_classify_scheme":
        hdr, hlen, pout = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, hdr, hlen, False, obs, f"{tag}_h")
        check_mem_access(st, pout, 8, True, obs, f"{tag}_po")
        rv = z3.BitVec(f"cs_{tag}", 64)
        pl = z3.BitVec(f"csp_{tag}", 64)
        st.path_conds.append(
            z3.And(
                z3.ULE(rv, bv64(_AUTH_SCHEME_APIKEY)),
                z3.Implies(
                    rv != bv64(_AUTH_SCHEME_NONE),
                    z3.And(z3.Or(pl == bv64(6), pl == bv64(7)), z3.ULE(pl, hlen)),
                ),
            )
        )
        st.mem = st.mem.store(pout, pl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_parse_header":
        hdr, hlen, out = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, hdr, hlen, False, obs, f"{tag}_h")
        check_mem_access(st, out, _AUTH_HDR_SIZE, True, obs, f"{tag}_out")
        rv = z3.BitVec(f"ph_{tag}", 64)
        sch = z3.BitVec(f"phs_{tag}", 64)
        off = z3.BitVec(f"pho_{tag}", 64)
        plen = z3.BitVec(f"phl_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_UNSUPPORTED)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And(
                        z3.UGE(sch, bv64(_AUTH_SCHEME_BEARER)),
                        z3.ULE(sch, bv64(_AUTH_SCHEME_APIKEY)),
                        z3.ULE(off, hlen),
                        z3.UGE(plen, bv64(1)),
                        z3.ULE(plen, bv64(_AUTH_MAX_TOK)),
                        z3.ULE(plen, hlen),
                        z3.ULE(off + plen, hlen),
                    ),
                ),
            )
        )
        st.mem = st.mem.store(out + bv64(_AUTH_HDR_SCHEME), sch, 8)
        st.mem = st.mem.store(out + bv64(_AUTH_HDR_PARAM_PTR), hdr + off, 8)
        st.mem = st.mem.store(out + bv64(_AUTH_HDR_PARAM_LEN), plen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_basic_decode":
        b64p, b64l, cbuf, ccap, uo, po, plo = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_slice(st, b64p, b64l, False, obs, f"{tag}_b64")
        _check_slice(st, cbuf, ccap, True, obs, f"{tag}_cbuf")
        check_mem_access(st, uo, 8, True, obs, f"{tag}_uo")
        check_mem_access(st, po, 8, True, obs, f"{tag}_po")
        check_mem_access(st, plo, 8, True, obs, f"{tag}_plo")
        rv = z3.BitVec(f"bdq_{tag}", 64)
        ul = z3.BitVec(f"bdu_{tag}", 64)
        poff = z3.BitVec(f"bdp_{tag}", 64)
        pl = z3.BitVec(f"bdl_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And(
                        z3.ULE(ul, ccap),
                        poff == ul + bv64(1),
                        z3.ULE(poff, ccap),
                        z3.ULE(pl, ccap),
                        z3.ULE(poff + pl, ccap),
                    ),
                ),
            )
        )
        st.mem = st.mem.store(uo, ul, 8)
        st.mem = st.mem.store(po, poff, 8)
        st.mem = st.mem.store(plo, pl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_http_copy_bytes":
        _check_slice(st, st.regs[0], st.regs[2], True, obs, f"{tag}_d")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_s")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_http_zero_bytes":
        _check_slice(st, st.regs[0], st.regs[1], True, obs, f"{tag}_d")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sha256":
        check_mem_access(st, st.regs[0], 32, True, obs, f"{tag}_out")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_in")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_jwt_ct_eq32":
        check_mem_access(st, st.regs[0], 32, False, obs, f"{tag}_a")
        check_mem_access(st, st.regs[1], 32, False, obs, f"{tag}_b")
        rv = z3.BitVec(f"eq32_{tag}", 64)
        st.path_conds.append(_bool01(rv))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_keyring_add_digest":
        check_mem_access(st, st.regs[0], _AUTH_KR_SIZE, True, obs, f"{tag}_kr")
        check_mem_access(st, st.regs[1], 32, False, obs, f"{tag}_d")
        rv = z3.BitVec(f"kad_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_FULL)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_auth_keyring_verify":
        check_mem_access(st, st.regs[0], _AUTH_KR_SIZE, False, obs, f"{tag}_kr")
        _check_slice(st, st.regs[1], st.regs[2], False, obs, f"{tag}_tok")
        rv = z3.BitVec(f"kv_{tag}", 64)
        st.path_conds.append(_in_set(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise AssertionError(f"Unexpected call target in auth.S: {target}")


# 1. mako_auth_ct_eq
register_spec(
    ProofSpec(
        name="mako_auth_ct_eq",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("b", bv64(_BUF_B), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_BUF_B),
            z3.ULE(st.regs[3], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_ct_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == z3.If(z3.ULT(e.regs[1], e.regs[3]), e.regs[1], e.regs[3]),
                    z3.ULE(st.regs[6], st.regs[4]),
                    z3.Implies(e.regs[1] != e.regs[3], st.regs[5] != bv64(0)),
                ),
                variant=lambda e, st: st.regs[4] - st.regs[6],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(e.regs[1] != e.regs[3], r.regs[0] == bv64(0)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 2. mako_auth_ascii_ieq
register_spec(
    ProofSpec(
        name="mako_auth_ascii_ieq",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("b", bv64(_BUF_B), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            st.regs[1] == bv64(_BUF_B),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_ieq_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.And(_bool01(r.regs[0]), r.mem.eq_mem(e.mem)),
    )
)

# 3. mako_auth_valid_token
register_spec(
    ProofSpec(
        name="mako_auth_valid_token",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_vt_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(_AUTH_MAX_TOK)),
                    z3.ULE(st.regs[2], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(
                z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(_AUTH_MAX_TOK))),
                r.regs[0] == bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 4. mako_auth_valid_cred
register_spec(
    ProofSpec(
        name="mako_auth_valid_cred",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_vc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], bv64(_AUTH_MAX_CRED)),
                    z3.ULE(st.regs[3], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(z3.UGT(e.regs[1], bv64(_AUTH_MAX_CRED)), r.regs[0] == bv64(0)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 5. mako_auth_find_colon
register_spec(
    ProofSpec(
        name="mako_auth_find_colon",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_fc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[2], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.Or(z3.ULT(r.regs[0], e.regs[1]), r.regs[0] == bv64(-1)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 6. mako_auth_b64_dec_char (exact RFC 4648 §4 alphabet proof)
def _b64_std_dec_spec(c: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        z3.ULT(c - bv64(ord("A")), bv64(26)),
        c - bv64(ord("A")),
        z3.If(
            z3.ULT(c - bv64(ord("a")), bv64(26)),
            (c - bv64(ord("a"))) + bv64(26),
            z3.If(
                z3.ULT(c - bv64(ord("0")), bv64(10)),
                (c - bv64(ord("0"))) + bv64(52),
                z3.If(
                    c == bv64(ord("+")),
                    bv64(62),
                    z3.If(c == bv64(ord("/")), bv64(63), bv64(-1)),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_auth_b64_dec_char",
        postcond=lambda e, r: z3.And(
            r.regs[0] == _b64_std_dec_spec(e.regs[0]),
            z3.Or(z3.ULE(r.regs[0], bv64(63)), r.regs[0] == bv64(-1)),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 7. mako_auth_valid_realm
register_spec(
    ProofSpec(
        name="mako_auth_valid_realm",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_vr_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(_AUTH_MAX_REALM)),
                    z3.ULE(st.regs[2], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[2],
            )
        ],
        postcond=lambda e, r: z3.And(
            _bool01(r.regs[0]),
            z3.Implies(
                z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(_AUTH_MAX_REALM))),
                r.regs[0] == bv64(0),
            ),
            r.mem.eq_mem(e.mem),
        ),
    )
)

# 8. mako_auth_b64_encode
register_spec(
    ProofSpec(
        name="mako_auth_b64_encode",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("olen", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_AUTH_MAX_CRED)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_be_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULE(st.regs[5], e.regs[1]),
                    z3.ULE(st.regs[6], e.regs[3]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[5],
            )
        ],
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[3]),
            ),
        ),
    )
)

# 9a. mako_auth_b64_emit_quad
register_spec(
    ProofSpec(
        name="mako_auth_b64_emit_quad",
        setup=lambda st: (
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("wout", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            z3.ULE(st.regs[0], bv64(63)),
            z3.ULE(st.regs[1], bv64(63)),
            z3.ULE(st.regs[2], bv64(63)),
            z3.ULE(st.regs[3], bv64(63)),
            z3.UGE(st.regs[4], bv64(1)),
            z3.ULE(st.regs[4], bv64(3)),
            st.regs[5] == bv64(_DST_BASE),
            z3.ULE(st.regs[6], bv64(_CAP)),
            st.regs[7] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    load_le(r.mem, e.regs[7], 8) == e.regs[4],
                    z3.ULE(e.regs[4], e.regs[6]),
                ),
            ),
        ),
    )
)

# 9b. mako_auth_b64_dec_quad
register_spec(
    ProofSpec(
        name="mako_auth_b64_dec_quad",
        setup=lambda st: (
            st.regions.append(MemRegion("src4", bv64(_BUF_A), bv64(4), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("wout", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            _bool01(st.regs[3]),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: _in_set(
            r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)
        ),
        call_handler=_auth_call_handler,
    )
)

# 10. mako_auth_b64_decode
register_spec(
    ProofSpec(
        name="mako_auth_b64_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("olen", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_bdec_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(80),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    st.regs[23] == e.regs[4],
                    (e.regs[1] & bv64(3)) == bv64(0),
                    (st.regs[24] & bv64(3)) == bv64(0),
                    z3.ULE(st.regs[24], e.regs[1]),
                    z3.ULE(st.regs[25], e.regs[3]),
                    *_saved_ok(
                        st,
                        e,
                        [
                            (29, 0), (30, 8), (19, 16), (20, 24), (21, 32),
                            (22, 40), (23, 48), (24, 56), (25, 64),
                        ],
                    ),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[24],
            )
        ],
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[3]),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 11. mako_auth_trim_bounds
register_spec(
    ProofSpec(
        name="mako_auth_trim_bounds",
        setup=lambda st: (
            st.regions.append(MemRegion("p", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("so", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("to", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_tb_lead",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[5] == e.regs[1],
                    z3.ULE(st.regs[4], st.regs[5]),
                ),
                variant=lambda e, st: st.regs[5] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lauth_tb_trail",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[4], st.regs[5]),
                    z3.ULE(st.regs[5], e.regs[1]),
                ),
                variant=lambda e, st: st.regs[5] - st.regs[4],
            ),
        ],
        postcond=lambda e, r: z3.And(
            z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[2], 8) + load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
    )
)

# 12. mako_auth_classify_scheme
register_spec(
    ProofSpec(
        name="mako_auth_classify_scheme",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("po", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            z3.ULE(r.regs[0], bv64(_AUTH_SCHEME_APIKEY)),
            z3.Implies(
                r.regs[0] != bv64(_AUTH_SCHEME_NONE),
                z3.And(
                    z3.Or(
                        load_le(r.mem, e.regs[2], 8) == bv64(6),
                        load_le(r.mem, e.regs[2], 8) == bv64(7),
                    ),
                    z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
                ),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 13. mako_auth_parse_header
register_spec(
    ProofSpec(
        name="mako_auth_parse_header",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("out", bv64(_HDR_BASE), bv64(_AUTH_HDR_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_HDR_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_UNSUPPORTED)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[2] + bv64(_AUTH_HDR_SCHEME), 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[2] + bv64(_AUTH_HDR_SCHEME), 8), bv64(3)),
                ),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 14. mako_auth_basic_decode
register_spec(
    ProofSpec(
        name="mako_auth_basic_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("b64", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("cred", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("uo", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("po", bv64(_OUT2_BASE), bv64(8), True)),
            st.regions.append(MemRegion("plo", bv64(_OUT3_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_OUT1_BASE),
            st.regs[5] == bv64(_OUT2_BASE),
            st.regs[6] == bv64(_OUT3_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    load_le(r.mem, e.regs[5], 8) == load_le(r.mem, e.regs[4], 8) + bv64(1),
                    z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[3]),
                    z3.ULE(load_le(r.mem, e.regs[6], 8), e.regs[3]),
                    z3.ULE(load_le(r.mem, e.regs[5], 8) + load_le(r.mem, e.regs[6], 8), e.regs[3]),
                ),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 15. mako_auth_basic_encode
register_spec(
    ProofSpec(
        name="mako_auth_basic_encode",
        stack_limit=768,
        setup=lambda st: (
            st.regions.append(MemRegion("user", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("pass", bv64(_BUF_B), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("olen", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_BUF_B),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_DST_BASE),
            z3.ULE(st.regs[5], bv64(_CAP)),
            st.regs[6] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[6], 8), e.regs[5]),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 16. mako_auth_basic_verify
register_spec(
    ProofSpec(
        name="mako_auth_basic_verify",
        stack_limit=768,
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("eu", bv64(_BUF_B), bv64(_CAP), False)),
            st.regions.append(MemRegion("ep", bv64(_DST_BASE), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_BUF_B),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_DST_BASE),
            z3.ULE(st.regs[5], bv64(_CAP)),
        ),
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_auth_call_handler,
    )
)

# 17. mako_auth_bearer_encode
register_spec(
    ProofSpec(
        name="mako_auth_bearer_encode",
        setup=lambda st: (
            st.regions.append(MemRegion("tok", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("olen", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, e.regs[4], 8) == e.regs[1] + bv64(7),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)

# 18. mako_auth_bearer_verify
register_spec(
    ProofSpec(
        name="mako_auth_bearer_verify",
        setup=lambda st: (
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("etok", bv64(_BUF_B), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_A),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_BUF_B),
            z3.ULE(st.regs[3], bv64(_CAP)),
        ),
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_auth_call_handler,
    )
)

# 19. mako_auth_keyring_init
register_spec(
    ProofSpec(
        name="mako_auth_keyring_init",
        setup=lambda st: st.regions.append(
            MemRegion("kr", bv64(_KR_BASE), bv64(_AUTH_KR_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_KR_BASE),
        loops=[
            LoopInvariant(
                label=".Lauth_ki_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    (st.regs[1] & bv64(7)) == bv64(0),
                    z3.ULE(st.regs[1], bv64(_AUTH_KR_SIZE)),
                ),
                variant=lambda e, st: bv64(_AUTH_KR_SIZE) - st.regs[1],
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
    )
)

# 20. mako_auth_keyring_add_digest
register_spec(
    ProofSpec(
        name="mako_auth_keyring_add_digest",
        setup=lambda st: (
            st.regions.append(MemRegion("kr", bv64(_KR_BASE), bv64(_AUTH_KR_SIZE), True)),
            st.regions.append(MemRegion("dig", bv64(_BUF_A), bv64(32), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_KR_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(load_le(st.mem, st.regs[0] + bv64(_AUTH_KR_COUNT), 8), bv64(_AUTH_MAX_KEYS)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_kad_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[2], bv64(_AUTH_MAX_KEYS)),
                    st.regs[3]
                    == e.regs[0] + bv64(_AUTH_KR_SLOTS) + st.regs[2] * bv64(_AUTH_SLOT_SIZE),
                ),
                variant=lambda e, st: bv64(_AUTH_MAX_KEYS) - st.regs[2],
            )
        ],
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_FULL)),
    )
)

# 21. mako_auth_keyring_add
register_spec(
    ProofSpec(
        name="mako_auth_keyring_add",
        setup=lambda st: (
            st.regions.append(MemRegion("kr", bv64(_KR_BASE), bv64(_AUTH_KR_SIZE), True)),
            st.regions.append(MemRegion("key", bv64(_BUF_A), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_KR_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        call_handler=_auth_call_handler,
    )
)

# 22. mako_auth_keyring_verify
register_spec(
    ProofSpec(
        name="mako_auth_keyring_verify",
        setup=lambda st: (
            st.regions.append(MemRegion("kr", bv64(_KR_BASE), bv64(_AUTH_KR_SIZE), False)),
            st.regions.append(MemRegion("tok", bv64(_BUF_A), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_KR_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lauth_kv_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[19] == e.regs[0],
                    z3.ULE(st.regs[23], bv64(_AUTH_MAX_KEYS)),
                    st.regs[22]
                    == e.regs[0] + bv64(_AUTH_KR_SLOTS) + st.regs[23] * bv64(_AUTH_SLOT_SIZE),
                    *_saved_ok(
                        st,
                        e,
                        [
                            (29, 0), (30, 8), (19, 16), (20, 24),
                            (21, 32), (22, 40), (23, 48), (24, 56),
                        ],
                    ),
                ),
                variant=lambda e, st: bv64(_AUTH_MAX_KEYS) - st.regs[23],
            )
        ],
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_auth_call_handler,
    )
)

# 23. mako_auth_keyring_verify_hdr
register_spec(
    ProofSpec(
        name="mako_auth_keyring_verify_hdr",
        setup=lambda st: (
            st.regions.append(MemRegion("kr", bv64(_KR_BASE), bv64(_AUTH_KR_SIZE), False)),
            st.regions.append(MemRegion("hdr", bv64(_BUF_A), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_KR_BASE),
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        postcond=lambda e, r: _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_auth_call_handler,
    )
)

# 24. mako_auth_write_challenge
register_spec(
    ProofSpec(
        name="mako_auth_write_challenge",
        setup=lambda st: (
            st.regions.append(MemRegion("realm", bv64(_BUF_A), bv64(_CAP), False)),
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("olen", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_BUF_A),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_DST_BASE),
            z3.ULE(st.regs[4], bv64(_CAP)),
            st.regs[5] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _in_set(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[4]),
            ),
        ),
        call_handler=_auth_call_handler,
    )
)
