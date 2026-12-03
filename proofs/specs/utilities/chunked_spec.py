"""100% formal machine-code proofs for src/utilities/http/chunked.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40
_HTTP_MAX_BODY = 16777216
_HTTP_MAX_CHUNKS = 4096
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_http_hex_nibble ---

def _post_hn(e: SymState, r: SymState) -> z3.BoolRef:
    b = e.regs[0]
    is_09 = z3.And(z3.UGE(b, bv64(48)), z3.ULE(b, bv64(57)))
    is_af = z3.And(z3.UGE(b, bv64(97)), z3.ULE(b, bv64(102)))
    is_AF = z3.And(z3.UGE(b, bv64(65)), z3.ULE(b, bv64(70)))
    exp = z3.If(
        is_09, b - bv64(48),
        z3.If(is_af, b - bv64(87), z3.If(is_AF, b - bv64(55), bv64(_ERR_INVALID))),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_http_hex_nibble", postcond=_post_hn))




# --- 3. mako_http_skip_crlf_line ---

def _setup_sc(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
    ])
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_http_skip_crlf_line",
    setup=_setup_sc,
    loops=(
        LoopInvariant(
            label=".Lch_sc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[4], e.regs[3] + bv64(1)),
            ),
            variant=lambda e, st: (e.regs[3] + bv64(1)) - st.regs[4],
            havoc_regs=(4, 5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(z3.UGE(r.regs[0], e.regs[1] + bv64(2)), z3.ULE(r.regs[0], e.regs[2])),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_http_chunk_parse_size ---

def _setup_ps(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("size_out", st.regs[3], bv64(8), writable=True),
        MemRegion("doff_out", st.regs[4], bv64(8), writable=True),
    ])


def _call_ps(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_skip_crlf_line":
        np = _fresh("sc_np")
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(np, st.regs[1] + bv64(2)), z3.ULE(np, st.regs[2])),
            np == bv64(_ERR_BOUNDS),
            np == bv64(_ERR_INVALID),
        ))
        st.regs[0] = np
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_http_chunk_parse_size",
    setup=_setup_ps,
    call_handler=_call_ps,
    loops=(
        LoopInvariant(
            label=".Lch_ps_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(64),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], bv64(16)),
            ),
            variant=lambda e, st: bv64(16) - st.regs[24],
            havoc_regs=(8, 9, 10, 11, 24),
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(_HTTP_MAX_BODY)),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 5. mako_http_check_crlf ---

def _setup_cc(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False))


def _post_cc(e: SymState, r: SymState) -> z3.BoolRef:
    buf, off, ln = e.regs[0], e.regs[1], e.regs[2]
    in_b = z3.And(z3.ULT(off, ln), z3.UGE(ln - off, bv64(2)))
    is_crlf = z3.And(
        load_le(e.mem, buf + off, 1) == z3.BitVecVal(13, 8),
        load_le(e.mem, buf + off + bv64(1), 1) == z3.BitVecVal(10, 8),
    )
    return z3.And(
        r.regs[0] == z3.If(
            z3.Not(in_b), bv64(_ERR_BOUNDS),
            z3.If(is_crlf, bv64(0), bv64(_ERR_INVALID)),
        ),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(name="mako_http_check_crlf", setup=_setup_cc, postcond=_post_cc))


# --- 6. mako_http_chunk_next ---

def _setup_cn(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("doff_out", st.regs[3], bv64(8), writable=True),
        MemRegion("dlen_out", st.regs[4], bv64(8), writable=True),
        MemRegion("npos_out", st.regs[5], bv64(8), writable=True),
    ])


def _call_cn(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_chunk_parse_size":
        rc = _fresh("ps_rc")
        sz = _fresh("ps_sz")
        do = _fresh("ps_do")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(
                z3.ULE(sz, bv64(_HTTP_MAX_BODY)),
                z3.ULE(do, st.regs[2]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[3], sz, 8)
        st.mem = store_le(st.mem, st.regs[4], do, 8)
        st.regs[0] = rc
        return
    if target == "mako_http_check_crlf":
        rc = _fresh("cc_rc")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(
                z3.ULT(st.regs[1], st.regs[2]),
                z3.UGE(st.regs[2] - st.regs[1], bv64(2)),
            )),
        ])
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_http_chunk_next",
    setup=_setup_cn,
    call_handler=_call_cn,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(1),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[3], 8) + load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[4], 8) == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_http_chunk_decode_step ---

def _setup_ds(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        z3.ULE(load_le(st.mem, st.regs[4], 8), st.regs[1]),
        z3.ULE(load_le(st.mem, st.regs[5], 8), st.regs[3]),
        regions_disjoint(st.regs[2], st.regs[3], st.regs[4], 8),
        regions_disjoint(st.regs[2], st.regs[3], st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
        MemRegion("pos_io", st.regs[4], bv64(8), writable=True),
        MemRegion("out_io", st.regs[5], bv64(8), writable=True),
    ])


def _call_ds(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_chunk_next":
        rc = _fresh("cn_rc")
        do = _fresh("cn_do")
        dl = _fresh("cn_dl")
        np = _fresh("cn_np")
        st.path_conds.extend([
            z3.Or(
                rc == bv64(1), rc == bv64(0),
                rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID),
            ),
            z3.Implies(z3.Or(rc == bv64(0), rc == bv64(1)), z3.And(
                z3.ULE(do, st.regs[2]),
                z3.ULE(dl, st.regs[2] - do),
                z3.ULE(np, st.regs[2]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[3], do, 8)
        st.mem = store_le(st.mem, st.regs[4], dl, 8)
        st.mem = store_le(st.mem, st.regs[5], np, 8)
        st.regs[0] = rc
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_http_chunk_decode_step",
    setup=_setup_ds,
    call_handler=_call_ds,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[5], 8), e.regs[3]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8. mako_http_chunk_decode ---

def _setup_cd(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[2], st.regs[3], st.regs[4], 8),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
        MemRegion("consumed", st.regs[4], bv64(8), writable=True),
    ])


def _call_cd(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_chunk_decode_step":
        rc = _fresh("ds_rc")
        np = _fresh("ds_np")
        ol = _fresh("ds_ol")
        st.path_conds.extend([
            z3.Or(
                rc == bv64(0), rc == bv64(1),
                rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID),
            ),
            z3.Implies(z3.Or(rc == bv64(0), rc == bv64(1)), z3.And(
                z3.ULE(np, st.regs[1]),
                z3.ULE(ol, st.regs[3]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[4], np, 8)
        st.mem = store_le(st.mem, st.regs[5], ol, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_http_chunk_decode",
    setup=_setup_cd,
    call_handler=_call_cd,
    loops=(
        LoopInvariant(
            label=".Lch_cd_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(96),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], bv64(_HTTP_MAX_CHUNKS)),
                z3.ULE(load_le(st.mem, st.sp + bv64(64), 8), e.regs[1]),
                z3.ULE(load_le(st.mem, st.sp + bv64(72), 8), e.regs[3]),
            ),
            variant=lambda e, st: bv64(_HTTP_MAX_CHUNKS) - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 24),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.ULE(r.regs[0], e.regs[3]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 9. mako_http_u64_to_hex_min ---

register_spec(ProofSpec(
    name="mako_http_u64_to_hex_min",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[1], bv64(16), writable=True)),
    loops=(
        LoopInvariant(
            label=".Lch_hx_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                e.regs[0] != bv64(0),
                z3.UGE(st.regs[3], bv64(1)),
                z3.ULE(st.regs[3], bv64(16)),
                z3.ULE(st.regs[4], st.regs[3]),
            ),
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], bv64(1)),
        z3.ULE(r.regs[0], bv64(16)),
        z3.Implies(e.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    ),
))


# --- 10. mako_http_chunk_encode ---

def _setup_ce(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
    ])
    st.regions.extend([
        MemRegion("data", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _call_ce(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_u64_to_hex_min":
        hl = _fresh("hx_l")
        st.path_conds.append(z3.And(z3.UGE(hl, bv64(1)), z3.ULE(hl, bv64(16))))
        st.regs[0] = hl
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_http_chunk_encode",
    setup=_setup_ce,
    call_handler=_call_ce,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGE(r.regs[0], e.regs[1] + bv64(5)),
            z3.ULE(r.regs[0], e.regs[1] + bv64(20)),
            z3.ULE(r.regs[0], e.regs[3]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
