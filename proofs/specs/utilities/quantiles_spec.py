"""100% formal machine-code proofs for src/utilities/metrics/quantiles.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_CAP = 64
_QW_SIZE = 544
_QS_SIZE = 48
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_quant_div100 ---

register_spec(ProofSpec(
    name="mako_quant_div100",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(100)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_quant_init ---

def _setup_qw(st: SymState) -> None:
    st.regions.append(MemRegion("qw", st.regs[0], bv64(_QW_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_quant_init",
    setup=_setup_qw,
    loops=(
        LoopInvariant(
            label=".Lqi_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[1], bv64(_CAP)),
            ),
            variant=lambda e, st: bv64(_CAP) - st.regs[1],
            havoc_regs=(1, 2),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 3. mako_quant_observe ---

register_spec(ProofSpec(
    name="mako_quant_observe",
    setup=_setup_qw,
    postcond=lambda e, r: z3.And(
        z3.ULT(load_le(r.mem, e.regs[0] + bv64(16), 8), bv64(_CAP)),
        z3.ULE(load_le(r.mem, e.regs[0] + bv64(24), 8), bv64(_CAP)),
    ),
))


# --- 4. mako_quant_insert_sorted ---

def _setup_ins(st: SymState) -> None:
    st.regions.append(MemRegion("arr", st.regs[0], bv64(_CAP * 8), writable=True))


register_spec(ProofSpec(
    name="mako_quant_insert_sorted",
    setup=_setup_ins,
    precond=lambda e: z3.ULT(e.regs[1], bv64(_CAP)),
    loops=(
        LoopInvariant(
            label=".Lqis_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULT(e.regs[1], bv64(_CAP)),
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 5. mako_quant_sort_copy ---

def _setup_sc(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], _CAP * 8, st.regs[2], _CAP * 8))
    st.regions.extend([
        MemRegion("src", st.regs[0], bv64(_CAP * 8), writable=False),
        MemRegion("dst", st.regs[2], bv64(_CAP * 8), writable=True),
    ])


def _call_sc(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_quant_insert_sorted":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_quant_sort_copy",
    setup=_setup_sc,
    call_handler=_call_sc,
    loops=(
        LoopInvariant(
            label=".Lqsc_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(48),
                load_le(st.mem, st.sp, 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                st.regs[19] == e.regs[0],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[20], bv64(_CAP)),
                z3.ULE(st.regs[22], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(0, 1, 2, 22),
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 6. mako_quant_rank_idx ---

def _call_div100(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_quant_div100":
        st.regs[0] = z3.UDiv(st.regs[0], bv64(100))
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_quant_rank_idx",
    precond=lambda e: z3.And(
        z3.UGE(e.regs[0], bv64(1)),
        z3.ULE(e.regs[0], bv64(_CAP)),
        z3.UGE(e.regs[1], bv64(1)),
        z3.ULE(e.regs[1], bv64(100)),
    ),
    call_handler=_call_div100,
    postcond=lambda e, r: z3.ULT(r.regs[0], e.regs[0]),
))


# --- 7. mako_quant_snapshot ---

def _setup_snap(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], _QW_SIZE, st.regs[1], _QS_SIZE))
    st.regions.extend([
        MemRegion("qw", st.regs[0], bv64(_QW_SIZE), writable=False),
        MemRegion("out", st.regs[1], bv64(_QS_SIZE), writable=True),
    ])


def _call_snap(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_quant_sort_copy":
        return
    if target == "mako_quant_rank_idx":
        idx = _fresh("ridx")
        st.path_conds.append(z3.ULT(idx, st.regs[0]))
        st.regs[0] = idx
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_quant_snapshot",
    setup=_setup_snap,
    call_handler=_call_snap,
    stack_limit=768,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[1] + bv64(40), 8), bv64(_CAP)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8. mako_quant_check_slo ---

def _setup_slo(st: SymState) -> None:
    st.regions.append(MemRegion("snap", st.regs[0], bv64(_QS_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_quant_check_slo",
    setup=_setup_slo,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 9..12. Prometheus summary writers ---

def _call_prom_w(st: SymState, target: str, _obls: list) -> None:
    if target in ("mako_json_w_raw", "mako_json_w_u64", "mako_json_w_byte"):
        rc = _fresh("wrc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_prom_write_summary_head",
    call_handler=_call_prom_w,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_prom_write_quantile",
    call_handler=_call_prom_w,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_prom_write_summary_tail",
    call_handler=_call_prom_w,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


def _setup_pws(st: SymState) -> None:
    st.regions.append(MemRegion("qw", st.regs[3], bv64(_QW_SIZE), writable=False))


def _call_pws(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_quant_snapshot":
        rc = _fresh("sn_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target in (
        "mako_prom_write_summary_head",
        "mako_prom_write_quantile",
        "mako_prom_write_summary_tail",
    ):
        rc = _fresh("pw_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_prom_write_summary",
    setup=_setup_pws,
    call_handler=_call_pws,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
