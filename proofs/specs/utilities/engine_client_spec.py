"""100% formal machine-code proofs for src/utilities/rpc/engine_client.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_IO = (1 << 64) - 12
_ERR_NOT_FOUND = (1 << 64) - 13
_MAX_LEN = 1 << 40
_U64_MAX = (1 << 64) - 1

_B0 = 0x1000_0000_0000
_B1 = 0x2000_0000_0000
_B2 = 0x3000_0000_0000
_B3 = 0x4000_0000_0000
_B4 = 0x5000_0000_0000
_B5 = 0x6000_0000_0000

_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


def _sat_inc(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(x == bv64(_U64_MAX), bv64(_U64_MAX), x + bv64(1))


def _writer_call(st: SymState, w_addr: z3.BitVecRef, allow_invalid: bool = False) -> None:
    """Generic compositional contract for MakoJsonWriter mutators."""
    old_len = load_le(st.mem, w_addr + bv64(8), 8)
    cap = load_le(st.mem, w_addr + bv64(16), 8)
    rc = _fresh("w_rc")
    new_len = _fresh("w_nlen")
    if allow_invalid:
        st.path_conds.append(z3.Or(
            rc == bv64(_OK), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS),
        ))
    else:
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_BOUNDS)))
    st.path_conds.append(z3.Implies(
        rc == bv64(_OK), z3.And(z3.ULE(old_len, new_len), z3.ULE(new_len, cap)),
    ))
    st.mem = store_le(st.mem, w_addr + bv64(8), new_len, 8)
    clobber_caller_saved(st, "w_clob")
    st.regs[0] = rc


def _w_init_call(st: SymState) -> None:
    w_addr, dst, cap = st.regs[0], st.regs[1], st.regs[2]
    st.mem = store_le(st.mem, w_addr, dst, 8)
    st.mem = store_le(st.mem, w_addr + bv64(8), bv64(0), 8)
    st.mem = store_le(st.mem, w_addr + bv64(16), cap, 8)
    clobber_caller_saved(st, "wi_clob")


def _obj_get_call(st: SymState, obls: list) -> None:
    buf_len = st.regs[2]
    vo_ptr, vl_ptr = st.regs[5], st.regs[6]
    rc = _fresh("og_rc")
    vo = _fresh("og_vo")
    vl = _fresh("og_vl")
    st.path_conds.extend([
        z3.Or(rc == bv64(_OK), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID)),
        z3.Implies(rc == bv64(_OK), z3.And(z3.ULE(vo, buf_len), z3.ULE(vl, buf_len - vo))),
    ])
    st.mem = store_le(st.mem, vo_ptr, vo, 8)
    st.mem = store_le(st.mem, vl_ptr, vl, 8)
    clobber_caller_saved(st, "og_clob")
    st.regs[0] = rc


def _bytes_eq_call(st: SymState) -> None:
    eq = _fresh("beq")
    st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
    clobber_caller_saved(st, "beq_clob")
    st.regs[0] = eq


def _peek_byte_call(st: SymState) -> None:
    b = _fresh("pb")
    st.path_conds.append(z3.Or(b == bv64(_ERR_INVALID), z3.ULE(b, bv64(255))))
    clobber_caller_saved(st, "pb_clob")
    st.regs[0] = b


def _mem_eq_words(m1, m2, base: z3.BitVecRef, n_words: int) -> z3.BoolRef:
    return z3.And(*[
        load_le(m1, base + bv64(8 * i), 8) == load_le(m2, base + bv64(8 * i), 8)
        for i in range(n_words)
    ])


# --- 1. mako_eapi_cfg_init ---

def _setup_cfg_init(st: SymState) -> None:
    st.path_conds.append(st.regs[0] == bv64(_B0))
    st.regions.append(MemRegion("cfg", bv64(_B0), bv64(64), writable=True))


def _post_cfg_init(e: SymState, r: SymState) -> z3.BoolRef:
    valid = z3.And(
        e.regs[1] != bv64(0),
        e.regs[2] != bv64(0),
        z3.ULE(e.regs[2], bv64(256)),
        e.regs[3] != bv64(0),
    )
    cfg = bv64(_B0)
    ok_fields = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, cfg + bv64(0), 8) == e.regs[1],
        load_le(r.mem, cfg + bv64(8), 8) == e.regs[2],
        load_le(r.mem, cfg + bv64(16), 8) == e.regs[3],
        load_le(r.mem, cfg + bv64(24), 8) == bv64(1),
        load_le(r.mem, cfg + bv64(32), 8) == bv64(0),
        load_le(r.mem, cfg + bv64(40), 8) == bv64(0),
        load_le(r.mem, cfg + bv64(48), 8) == bv64(0),
        load_le(r.mem, cfg + bv64(56), 8) == bv64(0),
    )
    return z3.If(valid, ok_fields, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)))


register_spec(ProofSpec(
    name="mako_eapi_cfg_init",
    setup=_setup_cfg_init,
    postcond=_post_cfg_init,
))


# --- 2. mako_eapi_next_id ---

def _setup_next_id(st: SymState) -> None:
    st.path_conds.append(st.regs[0] == bv64(_B0))
    st.regions.append(MemRegion("cfg", bv64(_B0), bv64(64), writable=True))


def _post_next_id(e: SymState, r: SymState) -> z3.BoolRef:
    cfg = bv64(_B0)
    old_id = load_le(e.mem, cfg + bv64(24), 8)
    old_sent = load_le(e.mem, cfg + bv64(32), 8)
    return z3.And(
        r.regs[0] == old_id,
        load_le(r.mem, cfg + bv64(24), 8) == _sat_inc(old_id),
        load_le(r.mem, cfg + bv64(32), 8) == _sat_inc(old_sent),
    )


register_spec(ProofSpec(
    name="mako_eapi_next_id",
    setup=_setup_next_id,
    postcond=_post_next_id,
))


# --- 3. mako_eapi_is_engine_err ---

register_spec(ProofSpec(
    name="mako_eapi_is_engine_err",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            z3.And(e.regs[0] >= bv64((1 << 64) - 38005), e.regs[0] <= bv64((1 << 64) - 38001)),
            bv64(1),
            bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_eapi_status_is_syncing ---

register_spec(ProofSpec(
    name="mako_eapi_status_is_syncing",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(z3.Or(e.regs[0] == bv64(3), e.regs[0] == bv64(4)), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 5, 6, 7. mako_eapi_w_quoted_{b256,addr,b64} ---

def _setup_w_quoted(in_size: int):
    def _setup(st: SymState) -> None:
        st.path_conds.extend([
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(
                load_le(st.mem, bv64(_B0) + bv64(8), 8),
                load_le(st.mem, bv64(_B0) + bv64(16), 8),
            ),
        ])
        st.regions.extend([
            MemRegion("w", bv64(_B0), bv64(24), writable=True),
            MemRegion("src", bv64(_B1), bv64(in_size), writable=False),
        ])
    return _setup


def _call_w_quoted(st: SymState, target: str, _obls: list) -> None:
    if target in ("mako_fmt_b256_0x", "mako_fmt_addr_0x", "mako_hex_encode"):
        clobber_caller_saved(st, "fmt_clob")
        out_len = 66 if target == "mako_fmt_b256_0x" else (
            42 if target == "mako_fmt_addr_0x" else 16
        )
        st.regs[0] = bv64(out_len)
        return
    if target == "mako_json_w_raw":
        _writer_call(st, st.regs[0])
        return
    raise AssertionError(f"unexpected call {target}")


def _post_writer_ok_or_bounds(e: SymState, r: SymState) -> z3.BoolRef:
    w = bv64(_B0)
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_BOUNDS)),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.ULE(load_le(e.mem, w + bv64(8), 8), load_le(r.mem, w + bv64(8), 8)),
                z3.ULE(load_le(r.mem, w + bv64(8), 8), load_le(e.mem, w + bv64(16), 8)),
            ),
        ),
    )


for _fn, _sz in (
    ("mako_eapi_w_quoted_b256", 32),
    ("mako_eapi_w_quoted_addr", 20),
    ("mako_eapi_w_quoted_b64", 8),
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_w_quoted(_sz),
        call_handler=_call_w_quoted,
        postcond=_post_writer_ok_or_bounds,
    ))


# --- 8, 9, 10. mako_eapi_w_kv_{b256,hex_u64,b64} ---

def _setup_w_kv(val_size: int | None):
    def _setup(st: SymState) -> None:
        st.path_conds.extend([
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            z3.ULE(st.regs[2], bv64(_MAX_LEN)),
            z3.ULE(
                load_le(st.mem, bv64(_B0) + bv64(8), 8),
                load_le(st.mem, bv64(_B0) + bv64(16), 8),
            ),
        ])
        st.regions.extend([
            MemRegion("w", bv64(_B0), bv64(24), writable=True),
            MemRegion("pfx", bv64(_B1), st.regs[2], writable=False),
        ])
        if val_size is not None:
            st.path_conds.append(st.regs[3] == bv64(_B2))
            st.regions.append(MemRegion("val", bv64(_B2), bv64(val_size), writable=False))
    return _setup


def _call_w_generic(st: SymState, target: str, _obls: list) -> None:
    if target in (
        "mako_json_w_raw", "mako_json_w_byte", "mako_json_w_hex_u64",
        "mako_op_rpc_write_hdr", "mako_eapi_w_quoted_b256",
        "mako_eapi_w_quoted_addr", "mako_eapi_w_quoted_b64",
        "mako_eapi_w_kv_b256", "mako_eapi_w_kv_hex_u64", "mako_eapi_w_kv_b64",
        "mako_eapi_w_fcu_state", "mako_eapi_w_attrs_core", "mako_eapi_w_attrs_opt",
    ):
        _writer_call(st, st.regs[0])
        return
    if target in ("mako_eapi_w_b256_array", "mako_eapi_w_new_payload_params",
                  "mako_http_write_engine_req"):
        _writer_call(st, st.regs[0], allow_invalid=True)
        return
    if target == "mako_json_w_init":
        _w_init_call(st)
        return
    raise AssertionError(f"unexpected call {target}")


for _fn, _vsz in (
    ("mako_eapi_w_kv_b256", 32),
    ("mako_eapi_w_kv_hex_u64", None),
    ("mako_eapi_w_kv_b64", 8),
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_w_kv(_vsz),
        call_handler=_call_w_generic,
        postcond=_post_writer_ok_or_bounds,
    ))


# --- 11, 12, 13. mako_eapi_w_{fcu_state,attrs_core,attrs_opt} ---

for _fn, _sz in (
    ("mako_eapi_w_fcu_state", 96),
    ("mako_eapi_w_attrs_core", 128),
    ("mako_eapi_w_attrs_opt", 128),
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_w_quoted(_sz),
        call_handler=_call_w_generic,
        postcond=_post_writer_ok_or_bounds,
    ))


# --- 14. mako_eapi_build_fcu_v3 ---

def _setup_build_fcu(st: SymState) -> None:
    st.path_conds.extend([
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_B0)),
        z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(_B1)),
        z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(_B2)),
        z3.ULE(st.regs[4], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("st", bv64(_B0), bv64(96), writable=False),
        MemRegion("attrs", bv64(_B1), bv64(128), writable=False),
        MemRegion("dst", bv64(_B2), st.regs[4], writable=True),
    ])


def _post_build_fcu(e: SymState, r: SymState) -> z3.BoolRef:
    inv = z3.Or(e.regs[1] == bv64(0), e.regs[3] == bv64(0))
    return z3.If(
        inv,
        r.regs[0] == bv64(_ERR_INVALID),
        z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BOUNDS)),
    )


register_spec(ProofSpec(
    name="mako_eapi_build_fcu_v3",
    setup=_setup_build_fcu,
    call_handler=_call_w_generic,
    postcond=_post_build_fcu,
))


# --- 15. mako_eapi_w_b256_array ---

def _setup_w_b256_array(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_B1)),
        z3.ULE(load_le(st.mem, bv64(_B0) + bv64(8), 8), load_le(st.mem, bv64(_B0) + bv64(16), 8)),
    ])
    st.regions.extend([
        MemRegion("w", bv64(_B0), bv64(24), writable=True),
        MemRegion("hashes", bv64(_B1), bv64(64 * 32), writable=False),
    ])


def _inv_w_b256_array(e: SymState, st: SymState) -> z3.BoolRef:
    w = bv64(_B0)
    return z3.And(
        st.sp == e.sp - bv64(48),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        st.regs[19] == w,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[21], bv64(64)),
        z3.Implies(st.regs[21] != bv64(0), st.regs[20] == bv64(_B1)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, w + bv64(16), 8) == load_le(e.mem, w + bv64(16), 8),
        z3.ULE(load_le(e.mem, w + bv64(8), 8), load_le(st.mem, w + bv64(8), 8)),
        z3.ULE(load_le(st.mem, w + bv64(8), 8), load_le(e.mem, w + bv64(16), 8)),
    )


def _post_w_b256_array(e: SymState, r: SymState) -> z3.BoolRef:
    w = bv64(_B0)
    inv = z3.Or(z3.UGT(e.regs[2], bv64(64)), z3.And(e.regs[2] != bv64(0), e.regs[1] == bv64(0)))
    return z3.If(
        inv,
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.ULE(load_le(e.mem, w + bv64(8), 8), load_le(r.mem, w + bv64(8), 8)),
                    z3.ULE(load_le(r.mem, w + bv64(8), 8), load_le(e.mem, w + bv64(16), 8)),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_eapi_w_b256_array",
    setup=_setup_w_b256_array,
    call_handler=_call_w_generic,
    loops=(LoopInvariant(
        label=".Lewba_loop",
        invariant=_inv_w_b256_array,
        variant=lambda _e, st: st.regs[21] - st.regs[22],
        havoc_sp=True,
    ),),
    postcond=_post_w_b256_array,
))


# --- 16. mako_eapi_w_new_payload_params ---

def _setup_w_np_params(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        st.regs[1] == bv64(_B1),
        z3.ULE(load_le(st.mem, bv64(_B0) + bv64(8), 8), load_le(st.mem, bv64(_B0) + bv64(16), 8)),
    ])
    st.regions.extend([
        MemRegion("w", bv64(_B0), bv64(24), writable=True),
        MemRegion("req", bv64(_B1), bv64(64), writable=False),
    ])


def _post_w_np_params(e: SymState, r: SymState) -> z3.BoolRef:
    w = bv64(_B0)
    return z3.And(
        z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.ULE(load_le(e.mem, w + bv64(8), 8), load_le(r.mem, w + bv64(8), 8)),
                z3.ULE(load_le(r.mem, w + bv64(8), 8), load_le(e.mem, w + bv64(16), 8)),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_eapi_w_new_payload_params",
    setup=_setup_w_np_params,
    call_handler=_call_w_generic,
    postcond=_post_w_np_params,
))


# --- 17. mako_eapi_build_new_payload ---

def _setup_build_np(st: SymState) -> None:
    st.path_conds.extend([
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_B0)),
        z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(_B1)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("req", bv64(_B0), bv64(64), writable=False),
        MemRegion("dst", bv64(_B1), st.regs[3], writable=True),
    ])


def _post_build_np(e: SymState, r: SymState) -> z3.BoolRef:
    req = bv64(_B0)
    ver = load_le(e.mem, req + bv64(0), 8)
    pptr = load_le(e.mem, req + bv64(8), 8)
    plen = load_le(e.mem, req + bv64(16), 8)
    bptr = load_le(e.mem, req + bv64(24), 8)
    bcnt = load_le(e.mem, req + bv64(32), 8)
    pb = load_le(e.mem, req + bv64(40), 8)
    rptr = load_le(e.mem, req + bv64(48), 8)
    rlen = load_le(e.mem, req + bv64(56), 8)
    valid = z3.And(
        e.regs[1] != bv64(0),
        e.regs[2] != bv64(0),
        z3.Or(ver == bv64(3), ver == bv64(4)),
        pptr != bv64(0),
        plen != bv64(0),
        z3.ULE(bcnt, bv64(64)),
        z3.Implies(bcnt != bv64(0), bptr != bv64(0)),
        pb != bv64(0),
        z3.Implies(rlen != bv64(0), rptr != bv64(0)),
    )
    return z3.If(
        valid,
        z3.Or(
            z3.ULE(r.regs[0], e.regs[3]),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_eapi_build_new_payload",
    setup=_setup_build_np,
    call_handler=_call_w_generic,
    postcond=_post_build_np,
))


# --- 18. mako_eapi_build_get_payload ---

def _setup_build_gp(st: SymState) -> None:
    st.path_conds.extend([
        z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(_B0)),
        z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(_B1)),
        z3.ULE(st.regs[4], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("pid", bv64(_B0), bv64(8), writable=False),
        MemRegion("dst", bv64(_B1), st.regs[4], writable=True),
    ])


def _post_build_gp(e: SymState, r: SymState) -> z3.BoolRef:
    valid = z3.And(
        z3.Or(e.regs[0] == bv64(3), e.regs[0] == bv64(4)),
        e.regs[2] != bv64(0),
        e.regs[3] != bv64(0),
    )
    return z3.If(
        valid,
        z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BOUNDS)),
        r.regs[0] == bv64(_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_eapi_build_get_payload",
    setup=_setup_build_gp,
    call_handler=_call_w_generic,
    postcond=_post_build_gp,
))


# --- 19. mako_eapi_parse_status_tok ---

def _setup_parse_status_tok(st: SymState) -> None:
    st.path_conds.extend([st.regs[0] == bv64(_B0), z3.ULE(st.regs[1], bv64(_MAX_LEN))])
    st.regions.append(MemRegion("tok", bv64(_B0), st.regs[1], writable=False))


def _call_bytes_eq_only(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_msel_bytes_eq":
        _bytes_eq_call(st)
        return
    raise AssertionError(f"unexpected call {target}")


def _post_parse_status_tok(e: SymState, r: SymState) -> z3.BoolRef:
    tlen = e.regs[1]
    res = r.regs[0]
    return z3.And(
        z3.Or(
            res == bv64(_ERR_INVALID),
            z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(5))),
        ),
        z3.Implies(res == bv64(1), tlen == bv64(7)),
        z3.Implies(z3.Or(res == bv64(2), res == bv64(3)), tlen == bv64(9)),
        z3.Implies(res == bv64(4), tlen == bv64(10)),
        z3.Implies(res == bv64(5), tlen == bv64(20)),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_status_tok",
    setup=_setup_parse_status_tok,
    call_handler=_call_bytes_eq_only,
    postcond=_post_parse_status_tok,
))


# --- 20. mako_eapi_parse_quoted_hex ---

def _setup_parse_qhex(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        st.regs[2] == bv64(_B1),
    ])
    st.regions.extend([
        MemRegion("tok", bv64(_B0), st.regs[1], writable=False),
        MemRegion("out", bv64(_B1), bv64(64), writable=True),
    ])


def _call_parse_qhex(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_hex_decode":
        rc = _fresh("hd_rc")
        st.path_conds.append(z3.Or(
            rc == bv64(_ERR_INVALID), z3.And(rc >= bv64(0), z3.ULE(rc, bv64(64))),
        ))
        clobber_caller_saved(st, "hd_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_parse_qhex(e: SymState, r: SymState) -> z3.BoolRef:
    ob = e.regs[3]
    tlen = e.regs[1]
    bad_shape = z3.Or(ob == bv64(0), z3.UGT(ob, bv64(64)), tlen != (ob << bv64(1)) + bv64(4))
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(bad_shape, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem))),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_quoted_hex",
    setup=_setup_parse_qhex,
    call_handler=_call_parse_qhex,
    postcond=_post_parse_qhex,
))


# --- 21. mako_eapi_parse_ps_lvh ---

def _setup_ps_lvh(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        st.regs[3] == bv64(_B1),
        st.regs[4] == bv64(_B2),
    ])
    st.regions.extend([
        MemRegion("buf", bv64(_B0), st.regs[2], writable=False),
        MemRegion("lvh", bv64(_B1), bv64(32), writable=True),
        MemRegion("has_lvh", bv64(_B2), bv64(8), writable=True),
    ])


def _call_ps_lvh(st: SymState, target: str, obls: list) -> None:
    if target == "mako_json_obj_get":
        _obj_get_call(st, obls)
        return
    if target == "mako_msel_bytes_eq":
        _bytes_eq_call(st)
        return
    if target == "mako_eapi_parse_quoted_hex":
        rc = _fresh("pqh_rc")
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, "pqh_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_ps_lvh(e: SymState, r: SymState) -> z3.BoolRef:
    has_out = bv64(_B2)
    hv = load_le(r.mem, has_out, 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(r.regs[0] == bv64(_OK), z3.Or(hv == bv64(0), hv == bv64(1))),
        z3.Implies(r.regs[0] == bv64(_ERR_INVALID), hv == load_le(e.mem, has_out, 8)),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_ps_lvh",
    setup=_setup_ps_lvh,
    call_handler=_call_ps_lvh,
    postcond=_post_ps_lvh,
))


# --- 22. mako_eapi_parse_ps_val_err ---

def _setup_ps_val_err(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        st.regs[3] == bv64(_B1),
        st.regs[4] == bv64(_B2),
        st.regs[5] == bv64(_B3),
    ])
    st.regions.extend([
        MemRegion("buf", bv64(_B0), st.regs[2], writable=False),
        MemRegion("off_out", bv64(_B1), bv64(8), writable=True),
        MemRegion("len_out", bv64(_B2), bv64(8), writable=True),
        MemRegion("has_err", bv64(_B3), bv64(8), writable=True),
    ])


def _call_ps_val_err(st: SymState, target: str, obls: list) -> None:
    if target == "mako_json_obj_get":
        _obj_get_call(st, obls)
        return
    if target == "mako_msel_bytes_eq":
        _bytes_eq_call(st)
        return
    if target == "mako_json_peek_byte":
        _peek_byte_call(st)
        return
    raise AssertionError(f"unexpected call {target}")


def _post_ps_val_err(e: SymState, r: SymState) -> z3.BoolRef:
    eo = load_le(r.mem, bv64(_B1), 8)
    el = load_le(r.mem, bv64(_B2), 8)
    he = load_le(r.mem, bv64(_B3), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.Or(he == bv64(0), he == bv64(1)),
                z3.ULE(eo, e.regs[2]),
                z3.ULE(el, e.regs[2] - eo),
                z3.Implies(he == bv64(0), z3.And(eo == bv64(0), el == bv64(0))),
            ),
        ),
        z3.Implies(
            r.regs[0] == bv64(_ERR_INVALID),
            z3.And(
                eo == load_le(e.mem, bv64(_B1), 8),
                el == load_le(e.mem, bv64(_B2), 8),
                he == load_le(e.mem, bv64(_B3), 8),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_ps_val_err",
    setup=_setup_ps_val_err,
    call_handler=_call_ps_val_err,
    postcond=_post_ps_val_err,
))


# --- 23. mako_eapi_parse_payload_status ---

def _setup_parse_ps(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        st.regs[3] == bv64(_B1),
    ])
    st.regions.extend([
        MemRegion("buf", bv64(_B0), st.regs[2], writable=False),
        MemRegion("out", bv64(_B1), bv64(64), writable=True),
    ])


def _call_parse_ps(st: SymState, target: str, obls: list) -> None:
    if target == "mako_json_obj_get":
        _obj_get_call(st, obls)
        return
    if target == "mako_eapi_parse_status_tok":
        rc = _fresh("pst_rc")
        st.path_conds.append(z3.Or(
            rc == bv64(_ERR_INVALID), z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(5))),
        ))
        clobber_caller_saved(st, "pst_clob")
        st.regs[0] = rc
        return
    if target == "mako_eapi_parse_ps_lvh":
        lvh_ptr, has_ptr = st.regs[3], st.regs[4]
        rc = _fresh("lvh_rc")
        hv = _fresh("lvh_has")
        st.path_conds.extend([
            z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)),
            z3.Or(hv == bv64(0), hv == bv64(1)),
        ])
        for i in range(4):
            st.mem = store_le(st.mem, lvh_ptr + bv64(8 * i), _fresh(f"lvh_w{i}"), 8)
        st.mem = store_le(st.mem, has_ptr, hv, 8)
        clobber_caller_saved(st, "lvh_clob")
        st.regs[0] = rc
        return
    if target == "mako_eapi_parse_ps_val_err":
        buf_len = st.regs[2]
        off_p, len_p, has_p = st.regs[3], st.regs[4], st.regs[5]
        rc = _fresh("ve_rc")
        eo = _fresh("ve_off")
        el = _fresh("ve_len")
        he = _fresh("ve_has")
        st.path_conds.extend([
            z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)),
            z3.Or(he == bv64(0), he == bv64(1)),
            z3.ULE(eo, buf_len),
            z3.ULE(el, buf_len - eo),
            z3.Implies(he == bv64(0), z3.And(eo == bv64(0), el == bv64(0))),
        ])
        st.mem = store_le(st.mem, off_p, eo, 8)
        st.mem = store_le(st.mem, len_p, el, 8)
        st.mem = store_le(st.mem, has_p, he, 8)
        clobber_caller_saved(st, "ve_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_parse_ps(e: SymState, r: SymState) -> z3.BoolRef:
    out = bv64(_B1)
    status = load_le(r.mem, out + bv64(0), 8)
    flags = load_le(r.mem, out + bv64(8), 8)
    lvh_zero = z3.And(*[load_le(r.mem, out + bv64(16 + 8 * i), 8) == bv64(0) for i in range(4)])
    eo = load_le(r.mem, out + bv64(48), 8)
    el = load_le(r.mem, out + bv64(56), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.UGE(status, bv64(1)),
                z3.ULE(status, bv64(5)),
                z3.ULE(flags, bv64(3)),
                z3.Implies((flags & bv64(1)) == bv64(0), lvh_zero),
                z3.ULE(eo, e.regs[2]),
                z3.ULE(el, e.regs[2] - eo),
                z3.Implies((flags & bv64(2)) == bv64(0), z3.And(eo == bv64(0), el == bv64(0))),
            ),
        ),
        z3.Implies(r.regs[0] == bv64(_ERR_INVALID), _mem_eq_words(r.mem, e.mem, out, 8)),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_payload_status",
    setup=_setup_parse_ps,
    call_handler=_call_parse_ps,
    postcond=_post_parse_ps,
))


# --- 24. mako_eapi_parse_fcu_resp ---

def _setup_parse_fcu(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        z3.ULE(st.regs[1], st.regs[2]),
        st.regs[3] == bv64(_B1),
    ])
    st.regions.extend([
        MemRegion("buf", bv64(_B0), st.regs[2], writable=False),
        MemRegion("out", bv64(_B1), bv64(80), writable=True),
    ])


def _call_parse_fcu(st: SymState, target: str, obls: list) -> None:
    if target == "mako_json_obj_get":
        _obj_get_call(st, obls)
        return
    if target == "mako_msel_bytes_eq":
        _bytes_eq_call(st)
        return
    if target == "mako_eapi_parse_quoted_hex":
        out_p = st.regs[2]
        rc = _fresh("pqh_rc")
        pid = _fresh("pqh_pid")
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, out_p, pid, 8)
        clobber_caller_saved(st, "pqh_clob")
        st.regs[0] = rc
        return
    if target == "mako_eapi_parse_payload_status":
        out_p = st.regs[3]
        rc = _fresh("pps_rc")
        st_v = _fresh("pps_st")
        fl_v = _fresh("pps_fl")
        st.path_conds.extend([
            z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)),
            z3.UGE(st_v, bv64(1)),
            z3.ULE(st_v, bv64(5)),
            z3.ULE(fl_v, bv64(3)),
        ])
        # Atomic: writes out[0..64) only when rc == OK.
        for off, val in ((0, st_v), (8, fl_v)):
            cur = load_le(st.mem, out_p + bv64(off), 8)
            st.mem = store_le(st.mem, out_p + bv64(off), z3.If(rc == bv64(_OK), val, cur), 8)
        clobber_caller_saved(st, "pps_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_parse_fcu(e: SymState, r: SymState) -> z3.BoolRef:
    out = bv64(_B1)
    status = load_le(r.mem, out + bv64(0), 8)
    fcu_flags = load_le(r.mem, out + bv64(64), 8)
    fcu_pid = load_le(r.mem, out + bv64(72), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(
                z3.UGE(status, bv64(1)),
                z3.ULE(status, bv64(5)),
                z3.Or(fcu_flags == bv64(0), fcu_flags == bv64(1)),
                z3.Implies(fcu_flags == bv64(0), fcu_pid == bv64(0)),
            ),
        ),
        z3.Implies(r.regs[0] == bv64(_ERR_INVALID), _mem_eq_words(r.mem, e.mem, out, 10)),
    )


register_spec(ProofSpec(
    name="mako_eapi_parse_fcu_resp",
    setup=_setup_parse_fcu,
    call_handler=_call_parse_fcu,
    postcond=_post_parse_fcu,
))


# --- 25. mako_eapi_frame_http_req ---

def _setup_frame_http(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(_B1)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(_B2)),
        z3.ULE(st.regs[5], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("cfg", bv64(_B0), bv64(64), writable=False),
        MemRegion("body", bv64(_B1), st.regs[3], writable=False),
        MemRegion("dst", bv64(_B2), st.regs[5], writable=True),
    ])


def _post_frame_http(e: SymState, r: SymState) -> z3.BoolRef:
    inv = z3.Or(e.regs[2] == bv64(0), e.regs[3] == bv64(0), e.regs[4] == bv64(0))
    return z3.If(
        inv,
        r.regs[0] == bv64(_ERR_INVALID),
        z3.Or(
            z3.ULE(r.regs[0], e.regs[5]),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_BOUNDS),
        ),
    )


register_spec(ProofSpec(
    name="mako_eapi_frame_http_req",
    setup=_setup_frame_http,
    call_handler=_call_w_generic,
    postcond=_post_frame_http,
))


# --- 26. mako_eapi_unwrap_rpc_body ---

def _setup_unwrap_rpc(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        st.regs[5] == bv64(_B1),
    ])
    st.regions.extend([
        MemRegion("buf", bv64(_B0), st.regs[3], writable=False),
        MemRegion("rpc_out", bv64(_B1), bv64(64), writable=True),
    ])


def _call_unwrap_rpc(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_rpc_parse_resp":
        rc = _fresh("rpr_rc")
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, "rpr_clob")
        st.regs[0] = rc
        return
    if target == "mako_rpc_resp_id_u64":
        id_ptr = st.regs[2]
        rc = _fresh("rid_rc")
        gid = _fresh("rid_val")
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, id_ptr, gid, 8)
        clobber_caller_saved(st, "rid_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_unwrap_rpc(e: SymState, r: SymState) -> z3.BoolRef:
    bad_range = z3.Or(
        e.regs[2] == bv64(0),
        z3.UGT(e.regs[1], e.regs[3]),
        z3.UGT(e.regs[2], e.regs[3] - e.regs[1]),
    )
    return z3.And(
        z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(bad_range, z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem))),
    )


register_spec(ProofSpec(
    name="mako_eapi_unwrap_rpc_body",
    setup=_setup_unwrap_rpc,
    call_handler=_call_unwrap_rpc,
    postcond=_post_unwrap_rpc,
))


# --- 27. mako_eapi_unwrap_http_resp ---

def _setup_unwrap_http(st: SymState) -> None:
    st.path_conds.extend([
        st.regs[0] == bv64(_B0),
        st.regs[1] == bv64(_B1),
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        st.regs[4] == bv64(_B2),
    ])
    st.regions.extend([
        MemRegion("cfg", bv64(_B0), bv64(64), writable=True),
        MemRegion("resp_buf", bv64(_B1), st.regs[2], writable=False),
        MemRegion("rpc_out", bv64(_B2), bv64(64), writable=True),
    ])


def _call_unwrap_http(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_parse_response":
        resp_len = st.regs[1]
        st_p, bo_p, bl_p = st.regs[2], st.regs[3], st.regs[4]
        rc = _fresh("hp_rc")
        hst = _fresh("hp_st")
        bo = _fresh("hp_bo")
        bl = _fresh("hp_bl")
        st.path_conds.extend([
            z3.Or(
                rc == bv64(_OK), rc == bv64(_ERR_NOT_FOUND),
                rc == bv64(_ERR_INVALID), rc == bv64(_ERR_BOUNDS),
            ),
            z3.Implies(rc == bv64(_OK), z3.And(z3.ULE(bo, resp_len), z3.ULE(bl, resp_len - bo))),
        ])
        st.mem = store_le(st.mem, st_p, hst, 8)
        st.mem = store_le(st.mem, bo_p, bo, 8)
        st.mem = store_le(st.mem, bl_p, bl, 8)
        clobber_caller_saved(st, "hp_clob")
        st.regs[0] = rc
        return
    if target == "mako_eapi_unwrap_rpc_body":
        rc = _fresh("urb_rc")
        st.path_conds.append(z3.Or(rc == bv64(_OK), rc == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, "urb_clob")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_unwrap_http(e: SymState, r: SymState) -> z3.BoolRef:
    cfg = bv64(_B0)
    old_err = load_le(e.mem, cfg + bv64(40), 8)
    new_err = load_le(r.mem, cfg + bv64(40), 8)
    new_http = load_le(r.mem, cfg + bv64(48), 8)
    new_rpc_err = load_le(r.mem, cfg + bv64(56), 8)
    return z3.And(
        z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_NOT_FOUND),
            r.regs[0] == bv64(_ERR_INVALID),
            r.regs[0] == bv64(_ERR_IO),
        ),
        z3.Implies(r.regs[0] == bv64(_ERR_NOT_FOUND), _mem_eq_words(r.mem, e.mem, cfg, 8)),
        z3.Implies(
            r.regs[0] == bv64(_OK),
            z3.And(new_http == bv64(200), new_rpc_err == bv64(0), new_err == old_err),
        ),
        z3.Implies(
            z3.Or(r.regs[0] == bv64(_ERR_INVALID), r.regs[0] == bv64(_ERR_IO)),
            new_err == _sat_inc(old_err),
        ),
    )


register_spec(ProofSpec(
    name="mako_eapi_unwrap_http_resp",
    setup=_setup_unwrap_http,
    call_handler=_call_unwrap_http,
    postcond=_post_unwrap_http,
))
