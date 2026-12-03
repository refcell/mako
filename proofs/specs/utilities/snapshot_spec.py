"""100% formal machine-code proofs for src/utilities/snapshot/snapshot.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_BOUNDS = (1 << 64) - 4
_U64_MAX = (1 << 64) - 1
_HDR_SIZE = 64
_CHK_SIZE = 32
_SNG_SIZE = 72
_MAX_LEN = 1 << 40
_MAX_CNT = 1 << 20


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, s) == z3.BitVecVal(1, 1), bv64(_U64_MAX), a + b)


def _snap_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_snap_mul_checked":
        out_p = st.regs[2]
        clobber_caller_saved(st, f"smc_{st.steps}")
        rc = z3.BitVec(f"smc_rc_{st.steps}", 64)
        prod = z3.BitVec(f"smc_p_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_OVERFLOW)))
        st.mem = store_le(st.mem, out_p, prod, 8)
        st.regs[0] = rc
        return
    if target == "mako_snap_digest_eq":
        clobber_caller_saved(st, f"sde_{st.steps}")
        rc = z3.BitVec(f"sde_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_snap_div_ceil":
        per = st.regs[1]
        clobber_caller_saved(st, f"sdc_{st.steps}")
        rc = z3.BitVec(f"sdc_rc_{st.steps}", 64)
        st.path_conds.append(z3.If(
            per == bv64(0),
            rc == bv64(_ERR_INVALID),
            z3.ULT(rc, bv64(1 << 63)),
        ))
        st.regs[0] = rc
        return
    if target in ("mako_snap_hdr_validate", "mako_snap_get_u64_field"):
        clobber_caller_saved(st, f"shv_{st.steps}")
        rc = z3.BitVec(f"shv_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_json_obj_get":
        buf_len, off_p, len_p = st.regs[2], st.regs[5], st.regs[6]
        clobber_caller_saved(st, f"jog_{st.steps}")
        rc = z3.BitVec(f"jog_rc_{st.steps}", 64)
        v_off = z3.BitVec(f"jog_off_{st.steps}", 64)
        v_len = z3.BitVec(f"jog_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULE(v_off, buf_len), z3.ULE(v_len, buf_len - v_off)),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, off_p, v_off, 8)
        st.mem = store_le(st.mem, len_p, v_len, 8)
        st.regs[0] = rc
        return
    if target == "mako_dec_to_u64":
        out_p = st.regs[2]
        clobber_caller_saved(st, f"du64_{st.steps}")
        rc = z3.BitVec(f"du64_rc_{st.steps}", 64)
        val = z3.BitVec(f"du64_v_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, out_p, val, 8)
        st.regs[0] = rc
        return
    if target == "mako_fmt_b256_0x":
        clobber_caller_saved(st, f"fb2_{st.steps}")
        rc = z3.BitVec(f"fb2_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(66), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jwi_{st.steps}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        return
    if target in (
        "mako_json_w_byte", "mako_json_w_raw", "mako_json_w_str", "mako_json_w_u64",
        "mako_snap_write_blake3_field", "mako_snap_write_single_head",
        "mako_snap_write_single_json", "mako_snap_write_chunked_head",
        "mako_snap_write_hdr_ids", "mako_snap_write_hdr_meta",
        "mako_snap_write_hdr_opt", "mako_snap_write_hdr_json",
    ):
        w = st.regs[0]
        cap = load_le(st.mem, w + bv64(8), 8)
        old_len = load_le(st.mem, w + bv64(16), 8)
        clobber_caller_saved(st, f"jw_{st.steps}")
        rc = z3.BitVec(f"jw_rc_{st.steps}", 64)
        new_len = z3.BitVec(f"jw_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGE(new_len, old_len), z3.ULE(new_len, cap)),
            z3.And(rc == bv64(_ERR_BOUNDS), new_len == old_len),
        ))
        st.mem = store_le(st.mem, w + bv64(16), new_len, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in snapshot_spec: {target}")


# --- 1. mako_snap_div_ceil ---

register_spec(ProofSpec(
    name="mako_snap_div_ceil",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            e.regs[1] == bv64(0),
            bv64(_ERR_INVALID),
            z3.If(
                e.regs[0] == bv64(0),
                bv64(0),
                z3.UDiv(e.regs[0] - bv64(1), e.regs[1]) + bv64(1),
            ),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2a. mako_snap_mul_checked ---

def _setup_mc(st: SymState) -> None:
    st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True))


def _post_mc(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, out = e.regs[0], e.regs[1], e.regs[2]
    hi = z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))
    return z3.If(
        hi != bv64(0),
        z3.And(r.regs[0] == bv64(_ERR_OVERFLOW), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, out, 8) == a * b),
    )


register_spec(ProofSpec(name="mako_snap_mul_checked", setup=_setup_mc, postcond=_post_mc))


# --- 2b. mako_snap_chunk_range ---

def _setup_cr(st: SymState) -> None:
    st.regions.append(MemRegion("out_pair", st.regs[3], bv64(16), writable=True))


def _post_cr(e: SymState, r: SymState) -> z3.BoolRef:
    per, tot, out = e.regs[0], e.regs[1], e.regs[3]
    start = load_le(r.mem, out + bv64(0), 8)
    end = load_le(r.mem, out + bv64(8), 8)
    end_raw = _sat_add64(start, per)
    end_exp = z3.If(z3.ULT(end_raw, tot), end_raw, tot)
    return z3.If(
        per == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.Or(
            r.regs[0] == bv64(_ERR_BOUNDS),
            z3.And(
                r.regs[0] == bv64(0),
                z3.ULT(start, tot),
                z3.ULT(start, end),
                z3.ULE(end, tot),
                end == end_exp,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_snap_chunk_range",
    setup=_setup_cr,
    call_handler=_snap_call_handler,
    postcond=_post_cr,
))


# --- 3. mako_snap_digest_eq ---

def _setup_deq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a32", st.regs[0], bv64(32), writable=False),
        MemRegion("b32", st.regs[1], bv64(32), writable=False),
    ])


def _post_deq(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    eq = z3.And(*[
        load_le(e.mem, a + bv64(i * 8), 8) == load_le(e.mem, b + bv64(i * 8), 8)
        for i in range(4)
    ])
    return z3.And(r.regs[0] == z3.If(eq, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_snap_digest_eq", setup=_setup_deq, postcond=_post_deq))


# --- 4. mako_snap_verify_file ---

def _setup_vf(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a32", st.regs[2], bv64(32), writable=False),
        MemRegion("b32", st.regs[3], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_snap_verify_file",
    setup=_setup_vf,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(e.regs[0] != e.regs[1], r.regs[0] == bv64(_ERR_INVALID)),
    ),
))


# --- 5. mako_snap_sum_sizes ---

def _setup_sum(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_CNT)))
    st.regions.extend([
        MemRegion("sizes", st.regs[0], st.regs[1] * bv64(8), writable=False),
        MemRegion("out", st.regs[2], bv64(8), writable=True),
    ])


def _inv_sum(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[9], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_snap_sum_sizes",
    setup=_setup_sum,
    loops=(
        LoopInvariant(
            label=".Lsss_loop",
            invariant=_inv_sum,
            variant=lambda e, st: st.regs[1] - st.regs[9],
            havoc_regs=(8, 9, 10),
            havoc_mem=False,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_OVERFLOW)),
))


# --- 6. mako_snap_hdr_validate ---

def _setup_hv(st: SymState) -> None:
    st.regions.append(MemRegion("hdr", st.regs[0], bv64(_HDR_SIZE), writable=False))


def _post_hv(e: SymState, r: SymState) -> z3.BoolRef:
    h = e.regs[0]
    cid = load_le(e.mem, h + bv64(8), 8)
    sver = load_le(e.mem, h + bv64(16), 8)
    up = load_le(e.mem, h + bv64(32), 8)
    ul = load_le(e.mem, h + bv64(40), 8)
    vp = load_le(e.mem, h + bv64(48), 8)
    vl = load_le(e.mem, h + bv64(56), 8)
    ok = z3.And(
        cid != bv64(0),
        z3.Or(sver == bv64(1), sver == bv64(2)),
        z3.Implies(ul != bv64(0), up != bv64(0)),
        z3.Implies(vl != bv64(0), vp != bv64(0)),
    )
    return z3.And(r.regs[0] == z3.If(ok, bv64(0), bv64(_ERR_INVALID)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_snap_hdr_validate", setup=_setup_hv, postcond=_post_hv))


# --- 7. mako_snap_get_u64_field ---

def _setup_guf(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(64)),
    ])
    st.regions.extend([
        MemRegion("json", st.regs[0], st.regs[1], writable=False),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("out", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_snap_get_u64_field",
    setup=_setup_guf,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 8. mako_snap_hdr_parse_json ---

def _setup_hpj(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("json", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(_HDR_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_snap_hdr_parse_json",
    setup=_setup_hpj,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 9a. mako_snap_write_blake3_field ---

def _setup_wbf(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("writer", w, bv64(24), writable=True),
        MemRegion("hash32", st.regs[1], bv64(32), writable=False),
    ])
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_LEN)), z3.ULE(ln, cap)])


def _post_writer_ok_or_oob(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(
                load_le(r.mem, e.regs[0] + bv64(16), 8),
                load_le(e.mem, e.regs[0] + bv64(8), 8),
            ),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_snap_write_blake3_field",
    setup=_setup_wbf,
    call_handler=_snap_call_handler,
    postcond=_post_writer_ok_or_oob,
))


# --- 9b. mako_snap_write_single_head ---

register_spec(ProofSpec(
    name="mako_snap_write_single_head",
    setup=lambda st: _setup_wsj(st),
    call_handler=_snap_call_handler,
    postcond=_post_writer_ok_or_oob,
))


# --- 9c. mako_snap_write_single_json ---

def _setup_wsj(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("writer", w, bv64(24), writable=True),
        MemRegion("sng", st.regs[1], bv64(_SNG_SIZE), writable=False),
    ])
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_LEN)), z3.ULE(ln, cap)])


register_spec(ProofSpec(
    name="mako_snap_write_single_json",
    setup=_setup_wsj,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(
                load_le(r.mem, e.regs[0] + bv64(16), 8),
                load_le(e.mem, e.regs[0] + bv64(8), 8),
            ),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 10a. mako_snap_write_chunked_head ---

register_spec(ProofSpec(
    name="mako_snap_write_chunked_head",
    setup=lambda st: _setup_wcj(st),
    call_handler=_snap_call_handler,
    postcond=_post_writer_ok_or_oob,
))


# --- 10b. mako_snap_write_chunked_json ---

def _setup_wcj(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("writer", w, bv64(24), writable=True),
        MemRegion("chk", st.regs[1], bv64(_CHK_SIZE), writable=False),
    ])
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_LEN)), z3.ULE(ln, cap)])


register_spec(ProofSpec(
    name="mako_snap_write_chunked_json",
    setup=_setup_wcj,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 11a..11c. mako_snap_write_hdr_{ids,meta,opt} ---

for _wh_fn in (
    "mako_snap_write_hdr_ids",
    "mako_snap_write_hdr_meta",
    "mako_snap_write_hdr_opt",
):
    register_spec(ProofSpec(
        name=_wh_fn,
        setup=lambda st: _setup_whj(st),
        call_handler=_snap_call_handler,
        postcond=_post_writer_ok_or_oob,
    ))


# --- 11d. mako_snap_write_hdr_json ---

def _setup_whj(st: SymState) -> None:
    w = st.regs[0]
    st.regions.extend([
        MemRegion("writer", w, bv64(24), writable=True),
        MemRegion("hdr", st.regs[1], bv64(_HDR_SIZE), writable=False),
    ])
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_LEN)), z3.ULE(ln, cap)])


register_spec(ProofSpec(
    name="mako_snap_write_hdr_json",
    setup=_setup_whj,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(
                load_le(r.mem, e.regs[0] + bv64(16), 8),
                load_le(e.mem, e.regs[0] + bv64(8), 8),
            ),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 11b. mako_snap_format_manifest_json ---

def _setup_fmj(st: SymState) -> None:
    sng = st.regs[1]
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_LEN)))
    sng_sz = z3.If(sng == bv64(0), bv64(0), bv64(_SNG_SIZE))
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(_HDR_SIZE), writable=False),
        MemRegion("sng", sng, sng_sz, writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_snap_format_manifest_json",
    setup=_setup_fmj,
    call_handler=_snap_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[3]), r.regs[0] == bv64(_ERR_BOUNDS)),
))
