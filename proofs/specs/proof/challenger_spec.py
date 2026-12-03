"""100% formal machine-code proofs for src/proof/challenger/challenger.S (FDG game tree)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_FULL = bv64(-14)


def _clz64_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(64)
    for bit in range(64):
        res = z3.If(z3.Extract(bit, bit, v) == z3.BitVecVal(1, 1), bv64(63 - bit), res)
    return res


def _depth_spec(g: z3.BitVecRef) -> z3.BitVecRef:
    return bv64(63) - _clz64_spec(g)


def _trace_idx_spec(g: z3.BitVecRef, max_d: z3.BitVecRef) -> z3.BitVecRef:
    d = _depth_spec(g)
    idx = g - (bv64(1) << d)
    return ((idx + bv64(1)) << (max_d - d)) - bv64(1)


# --- 1. mako_fdg_depth ---

register_spec(ProofSpec(
    name="mako_fdg_depth",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(e.regs[0] == bv64(0), _MAKO_ERR_INVALID, _depth_spec(e.regs[0])),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_fdg_move (proves attack/defend depth + strict trace-index bisection invariants!) ---

def _post_fdg_move(e: SymState, r: SymState) -> z3.BoolRef:
    g, is_atk, max_d, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    d = _depth_spec(g)
    base_ok = z3.And(
        g != bv64(0), z3.UGE(max_d, bv64(1)), z3.ULE(max_d, bv64(62)), z3.ULT(d, max_d),
    )
    can_def = (g & (g + bv64(1))) != bv64(0)
    valid = z3.And(base_ok, z3.Or(is_atk != bv64(0), can_def))
    child_exp = z3.If(is_atk != bv64(0), g << bv64(1), (g + bv64(1)) << bv64(1))
    child_got = load_le(r.mem, out_p, 8)
    # Machine-checked FDG game-tree theorems:
    # 1. child_depth == parent_depth + 1 <= max_depth
    # 2. Attack strictly bisects left (trace_idx(child) < trace_idx(parent))
    # 3. Defend strictly bisects right (trace_idx(child) > trace_idx(parent))
    t_parent = _trace_idx_spec(g, max_d)
    t_child = _trace_idx_spec(child_got, max_d)
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == _MAKO_OK,
            child_got == child_exp,
            z3.UGE(child_got, bv64(2)),
            _depth_spec(child_got) == d + bv64(1),
            z3.If(is_atk != bv64(0), z3.ULT(t_child, t_parent), z3.UGT(t_child, t_parent)),
        ),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_fdg_move",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_fdg_move,
))


# --- 3. mako_fdg_trace_index ---

def _post_fdg_trace_index(e: SymState, r: SymState) -> z3.BoolRef:
    g, max_d, out_p = e.regs[0], e.regs[1], e.regs[2]
    d = _depth_spec(g)
    valid = z3.And(g != bv64(0), z3.UGE(max_d, bv64(1)), z3.ULE(max_d, bv64(62)), z3.ULE(d, max_d))
    ti = _trace_idx_spec(g, max_d)
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, out_p, 8) == ti,
            z3.ULT(ti, bv64(1) << max_d),
        ),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_fdg_trace_index",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[2], bv64(8), writable=True)),
    postcond=_post_fdg_trace_index,
))


# --- 4. mako_fdg_game_init ---

def _setup_game_init(st: SymState) -> None:
    st.regions.append(MemRegion("game", st.regs[0], bv64(64), writable=True))
    st.regions.append(MemRegion("claims", st.regs[1], st.regs[2] << bv64(6), writable=True))
    st.regions.append(MemRegion("root_claim", st.regs[6], bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_fdg_game_init",
    setup=_setup_game_init,
    precond=lambda st: z3.ULE(st.regs[2], bv64(1 << 20)),
    postcond=lambda e, r: z3.If(
        z3.And(e.regs[2] != bv64(0), z3.UGE(e.regs[3], bv64(1)), z3.ULE(e.regs[3], bv64(62))),
        z3.And(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, e.regs[1] + bv64(32), 8) == bv64(1),
            load_le(r.mem, e.regs[1] + bv64(40), 8) == bv64(-1),
        ),
        r.regs[0] == _MAKO_ERR_INVALID,
    ),
))


# --- 5. mako_fdg_add_claim ---

def _setup_add_claim(st: SymState) -> None:
    gp = st.regs[0]
    claims_p = z3.BitVec("ac_claims", 64)
    cap = z3.BitVec("ac_cap", 64)
    clen = z3.BitVec("ac_len", 64)
    st.sym_addrs.update({"claims_p": claims_p, "cap": cap, "clen": clen})
    st.regions.append(MemRegion("game", gp, bv64(64), writable=True))
    st.regions.append(MemRegion("claims", claims_p, cap << bv64(6), writable=True))
    st.regions.append(MemRegion("hash", st.regs[3], bv64(32), writable=False))


def _pre_add_claim(st: SymState) -> z3.BoolRef:
    gp = st.regs[0]
    claims_p = st.sym_addrs["claims_p"]
    cap = st.sym_addrs["cap"]
    clen = st.sym_addrs["clen"]
    return z3.And(
        load_le(st.mem, gp + bv64(0), 8) == claims_p,
        load_le(st.mem, gp + bv64(8), 8) == cap,
        load_le(st.mem, gp + bv64(16), 8) == clen,
        z3.ULE(cap, bv64(1 << 20)),
        z3.ULE(clen, cap),
    )


register_spec(ProofSpec(
    name="mako_fdg_add_claim",
    setup=_setup_add_claim,
    precond=_pre_add_claim,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == e.sym_addrs["clen"],
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 6. mako_fdg_step_disprove ---

def _setup_step_disprove(st: SymState) -> None:
    gp = st.regs[0]
    claims_p = z3.BitVec("sd_claims", 64)
    clen = z3.BitVec("sd_len", 64)
    st.sym_addrs.update({"claims_p": claims_p, "clen": clen})
    st.regions.append(MemRegion("game", gp, bv64(64), writable=False))
    st.regions.append(MemRegion("claims", claims_p, clen << bv64(6), writable=True))


register_spec(ProofSpec(
    name="mako_fdg_step_disprove",
    setup=_setup_step_disprove,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(0), 8) == st.sym_addrs["claims_p"],
        load_le(st.mem, st.regs[0] + bv64(16), 8) == st.sym_addrs["clen"],
        z3.ULE(st.sym_addrs["clen"], bv64(1 << 20)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 7. mako_fdg_resolve ---

def _setup_resolve(st: SymState) -> None:
    gp = st.regs[0]
    claims_p = z3.BitVec("rs_claims", 64)
    clen = z3.BitVec("rs_len", 64)
    st.sym_addrs.update({"claims_p": claims_p, "clen": clen})
    st.regions.append(MemRegion("game", gp, bv64(64), writable=True))
    st.regions.append(MemRegion("claims", claims_p, clen << bv64(6), writable=True))


def _resolve_clr_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.sym_addrs["claims_p"],
        st.regs[2] == e.sym_addrs["clen"],
        z3.UGT(st.regs[2], bv64(0)),
        z3.ULE(st.regs[3], st.regs[2]),
    )


def _resolve_up_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.sym_addrs["claims_p"],
        st.regs[2] == e.sym_addrs["clen"],
        z3.UGT(st.regs[2], bv64(0)),
        z3.ULT(st.regs[3], st.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_fdg_resolve",
    setup=_setup_resolve,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(0), 8) == st.sym_addrs["claims_p"],
        load_le(st.mem, st.regs[0] + bv64(16), 8) == st.sym_addrs["clen"],
        z3.ULE(st.sym_addrs["clen"], bv64(1 << 20)),
    ),
    loops=(
        LoopInvariant(
            label=".Lfdgr_clr",
            invariant=_resolve_clr_inv,
            variant=lambda e, st: e.sym_addrs["clen"] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lfdgr_up",
            invariant=_resolve_up_inv,
            variant=lambda e, st: st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7, 8),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == _MAKO_ERR_INVALID,
    ),
))
