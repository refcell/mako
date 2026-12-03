"""100% formal machine-code proofs for src/utilities/op_rpc/op_rpc.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40
_L1ID_SIZE = 40
_L1REF_SIZE = 80
_L2REF_SIZE = 128
_OUT_SIZE = 160


def _op_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jwi_{st.steps}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        return
    if target in (
        "mako_json_w_raw",
        "mako_json_w_u64",
        "mako_json_w_hex_u64",
        "mako_op_rpc_write_hdr",
        "mako_op_rpc_write_block_tag",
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
    if target == "mako_op_rpc_req_noparams":
        cap = st.regs[4]
        clobber_caller_saved(st, f"rn_{st.steps}")
        rc = z3.BitVec(f"rn_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rc, cap), rc == bv64(_ERR_BOUNDS)))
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
    if target in (
        "mako_fmt_parse_b256_0x",
        "mako_op_rpc_parse_quoted_b256",
        "mako_snap_get_u64_field",
        "mako_op_rpc_get_b256_field",
        "mako_op_rpc_parse_l1_id",
        "mako_op_rpc_parse_l1_ref",
        "mako_op_rpc_parse_l2_ref",
    ):
        clobber_caller_saved(st, f"pr_{st.steps}")
        rc = z3.BitVec(f"pr_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in op_rpc_spec: {target}")


def _setup_writer(st: SymState) -> None:
    w = st.regs[0]
    st.regions.append(MemRegion("writer", w, bv64(24), writable=True))
    cap = load_le(st.mem, w + bv64(8), 8)
    ln = load_le(st.mem, w + bv64(16), 8)
    st.path_conds.extend([z3.ULE(cap, bv64(_MAX_LEN)), z3.ULE(ln, cap)])


def _post_writer_ok_oob(e: SymState, r: SymState) -> z3.BoolRef:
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


# --- 1. mako_op_rpc_write_block_tag ---

register_spec(ProofSpec(
    name="mako_op_rpc_write_block_tag",
    setup=_setup_writer,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[1], bv64(5)),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        _post_writer_ok_oob(e, r),
    ),
))


# --- 2a. mako_op_rpc_write_hdr ---

def _setup_wh(st: SymState) -> None:
    _setup_writer(st)
    st.path_conds.append(z3.ULE(st.regs[3], bv64(128)))
    st.regions.append(MemRegion("method", st.regs[2], st.regs[3], writable=False))


register_spec(ProofSpec(
    name="mako_op_rpc_write_hdr",
    setup=_setup_wh,
    call_handler=_op_call_handler,
    postcond=_post_writer_ok_oob,
))


# --- 2b. mako_op_rpc_req_noparams ---

def _setup_rn(st: SymState) -> None:
    st.path_conds.extend([z3.ULE(st.regs[2], bv64(128)), z3.ULE(st.regs[4], bv64(_MAX_LEN))])
    st.regions.extend([
        MemRegion("method", st.regs[1], st.regs[2], writable=False),
        MemRegion("dst", st.regs[3], st.regs[4], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_op_rpc_req_noparams",
    setup=_setup_rn,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 3..5. mako_op_rpc_req_{sync_status,rollup_config,chain_config} ---

def _setup_req3(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("dst", st.regs[1], st.regs[2], writable=True))


for _req_fn in (
    "mako_op_rpc_req_sync_status",
    "mako_op_rpc_req_rollup_config",
    "mako_op_rpc_req_chain_config",
):
    register_spec(ProofSpec(
        name=_req_fn,
        setup=_setup_req3,
        call_handler=_op_call_handler,
        postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[2]), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


# --- 6. mako_op_rpc_req_output_at_block ---

def _setup_ro(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[4], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("dst", st.regs[3], st.regs[4], writable=True))


register_spec(ProofSpec(
    name="mako_op_rpc_req_output_at_block",
    setup=_setup_ro,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[1], bv64(5)),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.Or(z3.ULE(r.regs[0], e.regs[4]), r.regs[0] == bv64(_ERR_BOUNDS)),
    ),
))


# --- 7. mako_op_rpc_req_raw_block ---

def _setup_rr(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("dst", st.regs[2], st.regs[3], writable=True))


register_spec(ProofSpec(
    name="mako_op_rpc_req_raw_block",
    setup=_setup_rr,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[3]), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# --- 8a. mako_op_rpc_parse_quoted_b256 ---

def _setup_qb(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("tok", st.regs[0], st.regs[1], writable=False),
        MemRegion("out32", st.regs[2], bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_op_rpc_parse_quoted_b256",
    setup=_setup_qb,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 8b. mako_op_rpc_get_b256_field ---

def _setup_gb(st: SymState) -> None:
    st.path_conds.extend([z3.ULE(st.regs[1], bv64(_MAX_LEN)), z3.ULE(st.regs[3], bv64(64))])
    st.regions.extend([
        MemRegion("json", st.regs[0], st.regs[1], writable=False),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("out32", st.regs[4], bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_op_rpc_get_b256_field",
    setup=_setup_gb,
    call_handler=_op_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 9..12. mako_op_rpc_parse_{l1_id,l1_ref,l2_ref,output_at_block} ---

def _make_parse_setup(out_sz: int):
    def _setup(st: SymState) -> None:
        st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
        st.regions.extend([
            MemRegion("json", st.regs[0], st.regs[1], writable=False),
            MemRegion("out", st.regs[2], bv64(out_sz), writable=True),
        ])
    return _setup


for _p_fn, _p_sz in (
    ("mako_op_rpc_parse_l1_id", _L1ID_SIZE),
    ("mako_op_rpc_parse_l1_ref", _L1REF_SIZE),
    ("mako_op_rpc_parse_l2_ref", _L2REF_SIZE),
    ("mako_op_rpc_parse_output_at_block", _OUT_SIZE),
):
    register_spec(ProofSpec(
        name=_p_fn,
        setup=_make_parse_setup(_p_sz),
        call_handler=_op_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
    ))


# --- 13. mako_op_rpc_sync_heads_ordered ---

register_spec(ProofSpec(
    name="mako_op_rpc_sync_heads_ordered",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            z3.And(z3.ULE(e.regs[0], e.regs[1]), z3.ULE(e.regs[1], e.regs[2])),
            bv64(0),
            bv64(_ERR_INVALID),
        ),
        r.mem.eq_mem(e.mem),
    ),
))
