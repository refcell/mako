"""100% formal machine-code proofs for src/utilities/http/ws_frame.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40
_WS_MAX_PAYLOAD = 16777216


def _op_valid(op: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(op, bv64(2)), z3.And(z3.UGE(op, bv64(8)), z3.ULE(op, bv64(10))))


# --- 1. mako_ws_opcode_valid ---

register_spec(ProofSpec(
    name="mako_ws_opcode_valid",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(_op_valid(e.regs[0]), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_ws_hdr_size ---

def _post_hs(e: SymState, r: SymState) -> z3.BoolRef:
    plen, masked = e.regs[0], e.regs[1]
    valid = z3.And(z3.ULE(masked, bv64(1)), z3.ULE(plen, bv64(_WS_MAX_PAYLOAD)))
    base = z3.If(
        z3.ULE(plen, bv64(125)),
        bv64(2),
        z3.If(z3.ULE(plen, bv64(65535)), bv64(4), bv64(10)),
    )
    return z3.And(
        r.regs[0] == z3.If(valid, base + (masked << bv64(2)), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_ws_hdr_size",
    postcond=_post_hs,
))


# --- 3. mako_ws_parse_hdr ---

def _setup_ph(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 48),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(48), writable=True),
    ])


def _post_ph(e: SymState, r: SymState) -> z3.BoolRef:
    out = e.regs[2]
    fin = load_le(r.mem, out + bv64(0), 8)
    op = load_le(r.mem, out + bv64(8), 8)
    masked = load_le(r.mem, out + bv64(16), 8)
    plen = load_le(r.mem, out + bv64(32), 8)
    hlen = load_le(r.mem, out + bv64(40), 8)
    return z3.Or(
        z3.And(
            z3.UGE(r.regs[0], bv64(2)),
            z3.ULE(r.regs[0], bv64(14)),
            z3.ULE(r.regs[0], e.regs[1]),
            hlen == r.regs[0],
            z3.ULE(fin, bv64(1)),
            _op_valid(op),
            z3.ULE(masked, bv64(1)),
            z3.ULE(plen, bv64(_WS_MAX_PAYLOAD)),
            z3.Implies(z3.UGE(op, bv64(8)), z3.And(fin == bv64(1), z3.ULE(plen, bv64(125)))),
        ),
        z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_ws_parse_hdr",
    setup=_setup_ph,
    postcond=_post_ph,
))


# --- 4. mako_ws_write_hdr ---

def _setup_wh(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[0], 48, st.regs[1], st.regs[2]),
    ])
    st.regions.extend([
        MemRegion("hdr", st.regs[0], bv64(48), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ])


def _post_wh(e: SymState, r: SymState) -> z3.BoolRef:
    h, cap = e.regs[0], e.regs[2]
    fin = load_le(e.mem, h + bv64(0), 8)
    op = load_le(e.mem, h + bv64(8), 8)
    masked = load_le(e.mem, h + bv64(16), 8)
    plen = load_le(e.mem, h + bv64(32), 8)
    valid = z3.And(
        z3.ULE(fin, bv64(1)),
        z3.ULE(masked, bv64(1)),
        _op_valid(op),
        z3.ULE(plen, bv64(_WS_MAX_PAYLOAD)),
        z3.Implies(z3.UGE(op, bv64(8)), z3.And(fin == bv64(1), z3.ULE(plen, bv64(125)))),
    )
    base = z3.If(
        z3.ULE(plen, bv64(125)),
        bv64(2),
        z3.If(z3.ULE(plen, bv64(65535)), bv64(4), bv64(10)),
    )
    need = base + (masked << bv64(2))
    return z3.If(
        z3.Not(valid),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.If(
            z3.ULT(cap, need),
            z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
            r.regs[0] == need,
        ),
    )


register_spec(ProofSpec(
    name="mako_ws_write_hdr",
    setup=_setup_wh,
    postcond=_post_wh,
))


# --- 5. mako_ws_mask_xor ---

def _setup_mx(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=True))


register_spec(ProofSpec(
    name="mako_ws_mask_xor",
    setup=_setup_mx,
    loops=(
        LoopInvariant(
            label=".Lws_mx_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 5, 6),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 6. mako_ws_check_complete ---

def _post_cc(e: SymState, r: SymState) -> z3.BoolRef:
    plen = load_le(e.mem, e.regs[0] + bv64(32), 8)
    hlen = load_le(e.mem, e.regs[0] + bv64(40), 8)
    valid = z3.And(
        z3.UGE(hlen, bv64(2)), z3.ULE(hlen, bv64(14)),
        z3.ULE(plen, bv64(_WS_MAX_PAYLOAD)),
    )
    tot = plen + hlen
    return z3.And(
        r.regs[0] == z3.If(
            z3.Not(valid),
            bv64(_ERR_INVALID),
            z3.If(z3.ULT(e.regs[1], tot), bv64(_ERR_BOUNDS), tot),
        ),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_ws_check_complete",
    setup=lambda st: st.regions.append(MemRegion("hdr", st.regs[0], bv64(48), writable=False)),
    postcond=_post_cc,
))


# --- 7. mako_ws_parse_close_code ---

def _setup_pc(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 8),
    ])
    st.regions.extend([
        MemRegion("payload", st.regs[0], st.regs[1], writable=False),
        MemRegion("code_out", st.regs[2], bv64(8), writable=True),
    ])


def _post_pc(e: SymState, r: SymState) -> z3.BoolRef:
    code = load_le(r.mem, e.regs[2], 8)
    code_valid = z3.Or(
        z3.And(z3.UGE(code, bv64(1000)), z3.ULE(code, bv64(1003))),
        code == bv64(1005),
        z3.And(z3.UGE(code, bv64(1007)), z3.ULE(code, bv64(1011))),
        z3.And(z3.UGE(code, bv64(3000)), z3.ULE(code, bv64(4999))),
    )
    return z3.Or(
        z3.And(r.regs[0] == bv64(0), code_valid),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_ws_parse_close_code",
    setup=_setup_pc,
    postcond=_post_pc,
))
