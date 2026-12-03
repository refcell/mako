"""100% formal machine-code proofs for src/utilities/json/arr.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40


def _arr_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_hex_decode_nibble":
        clobber_caller_saved(st, f"hdn_{st.steps}")
        rc = z3.BitVec(f"hdn_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rc, bv64(15)), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_json_is_u_esc":
        clobber_caller_saved(st, f"iue_{st.steps}")
        rc = z3.BitVec(f"iue_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_json_parse_u4_hex":
        clobber_caller_saved(st, f"pu4_{st.steps}")
        rc = z3.BitVec(f"pu4_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rc, bv64(0xFFFF)), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_json_encode_utf8":
        clobber_caller_saved(st, f"eu8_{st.steps}")
        rc = z3.BitVec(f"eu8_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(4))),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_json_unescape_u":
        out_p = st.regs[5]
        pos = st.regs[1]
        slen = st.regs[2]
        cap = st.regs[4]
        clobber_caller_saved(st, f"juu_{st.steps}")
        rc = z3.BitVec(f"juu_rc_{st.steps}", 64)
        nxt = z3.BitVec(f"juu_nxt_{st.steps}", 64)
        ok = z3.And(
            z3.UGE(rc, bv64(1)),
            z3.ULE(rc, bv64(4)),
            z3.ULE(rc, cap),
            z3.UGT(nxt, pos),
            z3.ULE(nxt, slen),
        )
        st.path_conds.append(z3.Or(ok, rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS)))
        st.mem = store_le(st.mem, out_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_json_unescape_esc":
        out_p = st.regs[5]
        pos = st.regs[1]
        slen = st.regs[2]
        cap = st.regs[4]
        clobber_caller_saved(st, f"jue_{st.steps}")
        rc = z3.BitVec(f"jue_rc_{st.steps}", 64)
        nxt = z3.BitVec(f"jue_nxt_{st.steps}", 64)
        ok = z3.And(
            z3.UGE(rc, bv64(1)),
            z3.ULE(rc, bv64(4)),
            z3.ULE(rc, cap),
            z3.UGT(nxt, pos),
            z3.ULE(nxt, slen),
        )
        st.path_conds.append(z3.Or(ok, rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS)))
        st.mem = store_le(st.mem, out_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_json_skip_ws":
        pos, slen = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"sws_{st.steps}")
        rc = z3.BitVec(f"sws_rc_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(rc, pos), z3.ULE(rc, slen)))
        st.regs[0] = rc
        return
    if target == "mako_json_next_tok":
        pos, slen, tok_p = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"ntk_{st.steps}")
        rc = z3.BitVec(f"ntk_rc_{st.steps}", 64)
        kind = z3.BitVec(f"ntk_k_{st.steps}", 64)
        st.path_conds.append(z3.ULE(kind, bv64(11)))
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, pos), z3.ULE(rc, slen)),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, tok_p, kind, 8)
        st.regs[0] = rc
        return
    if target == "mako_json_skip_value":
        pos, slen = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"skv_{st.steps}")
        rc = z3.BitVec(f"skv_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGT(rc, pos), z3.ULE(rc, slen)),
            rc == bv64(_ERR_INVALID),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in json_arr_spec: {target}")


# --- 1. mako_json_parse_u4_hex ---

def _setup_pu4(st: SymState) -> None:
    st.regions.append(MemRegion("hex4", st.regs[0], bv64(4), writable=False))


register_spec(ProofSpec(
    name="mako_json_parse_u4_hex",
    setup=_setup_pu4,
    call_handler=_arr_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], bv64(0xFFFF)), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 2. mako_json_encode_utf8 (exact RFC 3629 bit-level proof!) ---

def _setup_utf8(st: SymState) -> None:
    dst, cap = st.regs[0], st.regs[1]
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_LEN)))
    st.regions.append(MemRegion("dst", dst, cap, writable=True))


def _post_utf8(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, cp = e.regs[0], e.regs[1], e.regs[2]
    is_surr = z3.And(z3.UGE(cp, bv64(0xD800)), z3.ULE(cp, bv64(0xDFFF)))
    is_oob = z3.UGT(cp, bv64(0x10FFFF))
    need = z3.If(
        z3.ULT(cp, bv64(0x80)),
        bv64(1),
        z3.If(z3.ULT(cp, bv64(0x800)), bv64(2), z3.If(z3.ULE(cp, bv64(0xFFFF)), bv64(3), bv64(4))),
    )
    b0 = load_le(r.mem, dst, 1)
    ok_1 = z3.And(r.regs[0] == bv64(1), b0 == z3.Extract(7, 0, cp))
    ok_2 = z3.And(
        r.regs[0] == bv64(2),
        b0 == z3.Extract(7, 0, z3.LShR(cp, bv64(6)) | bv64(0xC0)),
        load_le(r.mem, dst + bv64(1), 1) == z3.Extract(7, 0, (cp & bv64(0x3F)) | bv64(0x80)),
    )
    ok_3 = z3.And(
        r.regs[0] == bv64(3),
        b0 == z3.Extract(7, 0, z3.LShR(cp, bv64(12)) | bv64(0xE0)),
        load_le(r.mem, dst + bv64(1), 1)
        == z3.Extract(7, 0, (z3.LShR(cp, bv64(6)) & bv64(0x3F)) | bv64(0x80)),
        load_le(r.mem, dst + bv64(2), 1) == z3.Extract(7, 0, (cp & bv64(0x3F)) | bv64(0x80)),
    )
    ok_4 = z3.And(
        r.regs[0] == bv64(4),
        b0 == z3.Extract(7, 0, z3.LShR(cp, bv64(18)) | bv64(0xF0)),
        load_le(r.mem, dst + bv64(1), 1)
        == z3.Extract(7, 0, (z3.LShR(cp, bv64(12)) & bv64(0x3F)) | bv64(0x80)),
        load_le(r.mem, dst + bv64(2), 1)
        == z3.Extract(7, 0, (z3.LShR(cp, bv64(6)) & bv64(0x3F)) | bv64(0x80)),
        load_le(r.mem, dst + bv64(3), 1) == z3.Extract(7, 0, (cp & bv64(0x3F)) | bv64(0x80)),
    )
    ok_enc = z3.If(
        need == bv64(1), ok_1,
        z3.If(need == bv64(2), ok_2, z3.If(need == bv64(3), ok_3, ok_4)),
    )
    return z3.If(
        z3.Or(is_surr, is_oob),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.If(z3.ULT(cap, need), r.regs[0] == bv64(_ERR_BOUNDS), ok_enc),
    )


register_spec(ProofSpec(
    name="mako_json_encode_utf8",
    setup=_setup_utf8,
    postcond=_post_utf8,
))


# --- 2b. mako_json_is_u_esc ---

def _setup_iue(st: SymState) -> None:
    st.regions.append(MemRegion("p2", st.regs[0], bv64(2), writable=False))


def _post_iue(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    b0 = load_le(e.mem, p, 1)
    b1 = load_le(e.mem, p + bv64(1), 1)
    is_u = z3.And(b0 == z3.BitVecVal(ord("\\"), 8), b1 == z3.BitVecVal(ord("u"), 8))
    want = z3.If(is_u, bv64(1), bv64(0))
    return z3.And(r.regs[0] == want, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_json_is_u_esc",
    setup=_setup_iue,
    postcond=_post_iue,
))

# --- 3. mako_json_unescape_u ---

def _setup_unesc_u(st: SymState) -> None:
    src, pos, slen, dst, cap, out_p = (st.regs[i] for i in range(6))
    st.path_conds.extend([
        z3.ULE(slen, bv64(_MAX_LEN)),
        z3.ULE(pos, slen),
        z3.ULE(cap, bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("nxt_out", out_p, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_json_unescape_u",
    setup=_setup_unesc_u,
    call_handler=_arr_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0], bv64(4)),
            z3.UGT(load_le(r.mem, e.regs[5], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 4. mako_json_unescape_esc ---

register_spec(ProofSpec(
    name="mako_json_unescape_esc",
    setup=_setup_unesc_u,
    call_handler=_arr_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0], bv64(4)),
            z3.UGT(load_le(r.mem, e.regs[5], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 5. mako_json_unescape_str (inductive loop: strict progress + output <= dst_cap) ---

def _setup_unesc_str(st: SymState) -> None:
    src, slen, dst, cap = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.extend([
        z3.ULE(slen, bv64(_MAX_LEN)),
        z3.ULE(cap, bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("dst", dst, cap, writable=True),
    ])


def _inv_unesc_str(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(80)
    return z3.And(
        st.sp == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[1]),
        z3.ULE(st.regs[24], e.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_json_unescape_str",
    setup=_setup_unesc_str,
    call_handler=_arr_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljus_loop",
            invariant=_inv_unesc_str,
            variant=lambda e, st: e.regs[1] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        19, 20, 21, 22, 23, 24),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[3]),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 6. mako_json_arr_init ---

def _setup_arr_init(st: SymState) -> None:
    buf, pos, slen, cur_out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.extend([z3.ULE(slen, bv64(_MAX_LEN)), z3.ULE(pos, slen)])
    st.regions.extend([
        MemRegion("buf", buf, slen, writable=False),
        MemRegion("cur_out", cur_out, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_json_arr_init",
    setup=_setup_arr_init,
    call_handler=_arr_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2])),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_json_arr_next ---

def _setup_arr_next(st: SymState) -> None:
    buf, slen, cur_io, off_out, len_out = (st.regs[i] for i in range(5))
    cur0 = load_le(st.mem, cur_io, 8)
    st.path_conds.extend([
        z3.ULE(slen, bv64(_MAX_LEN)),
        z3.ULE(cur0, slen),
        # Distinct 8-byte output cells so writes don't alias cursor_io
        z3.Or(z3.ULE(cur_io + bv64(8), off_out), z3.ULE(off_out + bv64(8), cur_io)),
        z3.Or(z3.ULE(cur_io + bv64(8), len_out), z3.ULE(len_out + bv64(8), cur_io)),
        z3.Or(z3.ULE(off_out + bv64(8), len_out), z3.ULE(len_out + bv64(8), off_out)),
    ])
    st.regions.extend([
        MemRegion("buf", buf, slen, writable=False),
        MemRegion("cur_io", cur_io, bv64(8), writable=True),
        MemRegion("off_out", off_out, bv64(8), writable=True),
        MemRegion("len_out", len_out, bv64(8), writable=True),
    ])


def _post_arr_next(e: SymState, r: SymState) -> z3.BoolRef:
    slen = e.regs[1]
    cur1 = load_le(r.mem, e.regs[2], 8)
    eoff = load_le(r.mem, e.regs[3], 8)
    elen = load_le(r.mem, e.regs[4], 8)
    yielded = z3.And(
        r.regs[0] == bv64(1),
        z3.ULE(cur1, slen),
        z3.ULE(eoff, slen),
        z3.ULE(elen, slen - eoff),
        z3.UGT(elen, bv64(0)),
    )
    done = z3.And(r.regs[0] == bv64(0), z3.ULE(cur1, slen))
    return z3.Or(yielded, done, r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_BOUNDS))


register_spec(ProofSpec(
    name="mako_json_arr_next",
    setup=_setup_arr_next,
    call_handler=_arr_call_handler,
    postcond=_post_arr_next,
))
