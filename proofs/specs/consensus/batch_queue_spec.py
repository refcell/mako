"""Formal verification specs for src/consensus/derive/batch_queue.S (17 functions)."""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_SBATCH_SIZE = 96
_BQE_SIZE = 176
_BQ_L1_CAP = 16
_BQ_BATCH_CAP = 32
_BQ_ORIGIN = 40
_BQ_L1_BLOCKS = 120
_BQ_ENTRIES = 1400
_BQ_SIZE = 7040

_FORK_ACT = z3.Function(
    "bq_fork_active", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BoolSort()
)
_FIND_ORG = z3.Function(
    "bq_find_org",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_VAL_SINGLE = z3.Function(
    "bq_val_single",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_VAL_SLOT = z3.Function(
    "bq_val_slot",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_L1_APP = z3.Function("bq_l1_app", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
_EMPTY_COND = z3.Function(
    "bq_empty_cond",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_EVAL_EMPTY = z3.Function(
    "bq_eval_empty",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_TRY_EMPTY = z3.Function(
    "bq_try_empty",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_L1_COPY_W0 = z3.Function("bq_copy80_w0", z3.BitVecSort(64), z3.BitVecSort(64))
_SB_COPY_W0 = z3.Function("bq_copy96_w0", z3.BitVecSort(64), z3.BitVecSort(64))
_MASK_RES_CNT = z3.Function("bq_mask_cnt", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
_SCAN_RES = z3.Function(
    "bq_scan_res",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)


def _disjoint(a: z3.BitVecRef, sa: z3.BitVecRef, b: z3.BitVecRef, sb: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + sa, a),
        z3.UGE(b + sb, b),
        z3.Or(z3.ULE(a + sa, b), z3.ULE(b + sb, a)),
    )


def _no_wrap(base: z3.BitVecRef, size: z3.BitVecRef) -> z3.BoolRef:
    return z3.UGE(base + size, base)


def _bq_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_binfo_copy80":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _BINFO_SIZE, True, obligations, f"c80d_0x{st.pc:x}")
        check_mem_access(st, src, _BINFO_SIZE, False, obligations, f"c80s_0x{st.pc:x}")
        st.mem = st.mem.store(dst, _L1_COPY_W0(src), 8)
        clobber_caller_saved(st, f"c80_{st.steps}")
        return

    if target == "mako_bq_entry_copy176":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _BQE_SIZE, True, obligations, f"c176d_0x{st.pc:x}")
        check_mem_access(st, src, _BQE_SIZE, False, obligations, f"c176s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c176_{st.steps}")
        return

    if target == "mako_rollup_fork_active":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"fk_0x{st.pc:x}")
        act = _FORK_ACT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, f"fk_{st.steps}")
        st.regs[0] = z3.If(act, bv64(1), bv64(0))
        return

    if target == "mako_bq_copy_batch96":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _SBATCH_SIZE, True, obligations, f"c96d_0x{st.pc:x}")
        check_mem_access(st, src, _SBATCH_SIZE, False, obligations, f"c96s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c96_{st.steps}")
        return

    if target == "mako_span_find_origin_idx":
        l1s, cnt, start, tgt = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        idx = _FIND_ORG(l1s, cnt, start, tgt)
        clobber_caller_saved(st, f"fo_{st.steps}")
        st.regs[0] = idx
        return

    if target == "mako_bq_l1_drop_prefix":
        bq, drop = st.regs[0], st.regs[1]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"dp_0x{st.pc:x}")
        cur = load_le(st.mem, bq, 8)
        new_cnt = z3.If(z3.UGE(drop, cur), bv64(0), cur - drop)
        st.mem = st.mem.store(bq, new_cnt, 8)
        clobber_caller_saved(st, f"dp_{st.steps}")
        return

    if target == "mako_bq_l1_append":
        bq, blk = st.regs[0], st.regs[1]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"la_bq_0x{st.pc:x}")
        check_mem_access(st, blk, _BINFO_SIZE, False, obligations, f"la_b_0x{st.pc:x}")
        res = _L1_APP(bq, blk)
        clobber_caller_saved(st, f"la_{st.steps}")
        st.regs[0] = res
        return

    if target == "mako_bq_store_slot":
        bq, idx, batch = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"ss_bq_0x{st.pc:x}")
        check_mem_access(st, batch, _SBATCH_SIZE, False, obligations, f"ss_b_0x{st.pc:x}")
        obligations.append(
            (
                f"ss_idx_0x{st.pc:x}",
                z3.Implies(z3.And(*st.path_conds), z3.ULT(idx, bv64(_BQ_BATCH_CAP))),
            )
        )
        clobber_caller_saved(st, f"ss_{st.steps}")
        return

    if target == "mako_batch_validate_single":
        batch, cfg, l1s, l1_cnt, parent, incl = (
            st.regs[0],
            st.regs[1],
            st.regs[2],
            st.regs[3],
            st.regs[4],
            st.regs[5],
        )
        check_mem_access(st, batch, _SBATCH_SIZE, False, obligations, f"vs_b_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"vs_c_0x{st.pc:x}")
        check_mem_access(st, parent, _L2BINFO_SIZE, False, obligations, f"vs_p_0x{st.pc:x}")
        check_mem_access(st, incl, _BINFO_SIZE, False, obligations, f"vs_i_0x{st.pc:x}")
        v = _VAL_SINGLE(batch, cfg, l1s, l1_cnt, parent, incl)
        clobber_caller_saved(st, f"vs_{st.steps}")
        st.regs[0] = v
        return

    if target == "mako_bq_check_empty_cond":
        v = _EMPTY_COND(
            st.regs[0],
            st.regs[1],
            st.regs[2],
            st.regs[3],
            st.regs[4],
            st.regs[5],
            st.regs[6],
            st.regs[7],
        )
        clobber_caller_saved(st, f"ec_{st.steps}")
        st.regs[0] = v
        return

    if target == "mako_bq_write_empty_sb":
        out_sb, par, ep, nts = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, out_sb, _SBATCH_SIZE, True, obligations, f"we_o_0x{st.pc:x}")
        check_mem_access(st, par, _L2BINFO_SIZE, False, obligations, f"we_p_0x{st.pc:x}")
        check_mem_access(st, ep, _BINFO_SIZE, False, obligations, f"we_e_0x{st.pc:x}")
        st.mem = st.mem.store(out_sb + bv64(72), nts, 8)
        clobber_caller_saved(st, f"we_{st.steps}")
        return

    if target == "mako_bq_validate_slot":
        bq, idx, cfg, par = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, bq, _BQ_SIZE, False, obligations, f"vsl_q_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"vsl_c_0x{st.pc:x}")
        check_mem_access(st, par, _L2BINFO_SIZE, False, obligations, f"vsl_p_0x{st.pc:x}")
        v = _VAL_SLOT(bq, idx, cfg, par)
        clobber_caller_saved(st, f"vsl_{st.steps}")
        st.regs[0] = v
        return

    if target == "mako_bq_read_slot_batch":
        bq, idx, out_sb = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, bq, _BQ_SIZE, False, obligations, f"rsb_q_0x{st.pc:x}")
        check_mem_access(st, out_sb, _SBATCH_SIZE, True, obligations, f"rsb_o_0x{st.pc:x}")
        obligations.append(
            (
                f"rsb_idx_0x{st.pc:x}",
                z3.Implies(z3.And(*st.path_conds), z3.ULT(idx, bv64(_BQ_BATCH_CAP))),
            )
        )
        clobber_caller_saved(st, f"rsb_{st.steps}")
        return

    if target == "mako_bq_apply_mask":
        bq, mask = st.regs[0], st.regs[1]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"am_0x{st.pc:x}")
        nc = _MASK_RES_CNT(bq, mask)
        st.mem = st.mem.store(bq + bv64(8), nc, 8)
        clobber_caller_saved(st, f"am_{st.steps}")
        return

    if target == "mako_bq_commit_mask":
        bq = st.regs[0]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"cm_0x{st.pc:x}")
        clobber_caller_saved(st, f"cm_{st.steps}")
        return

    if target == "mako_bq_scan_entries":
        bq, cfg, par, out_sb = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"se_q_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"se_c_0x{st.pc:x}")
        check_mem_access(st, par, _L2BINFO_SIZE, False, obligations, f"se_p_0x{st.pc:x}")
        check_mem_access(st, out_sb, _SBATCH_SIZE, True, obligations, f"se_o_0x{st.pc:x}")
        res = _SCAN_RES(bq, cfg, par, out_sb)
        clobber_caller_saved(st, f"se_{st.steps}")
        st.regs[0] = res
        return

    if target == "mako_bq_eval_empty":
        bq, cfg, par, ef, nts, pts = [st.regs[i] for i in range(6)]
        check_mem_access(st, bq, _BQ_SIZE, False, obligations, f"ee_q_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"ee_c_0x{st.pc:x}")
        check_mem_access(st, par, _L2BINFO_SIZE, False, obligations, f"ee_p_0x{st.pc:x}")
        res = _EVAL_EMPTY(bq, cfg, par, ef, nts, pts)
        clobber_caller_saved(st, f"ee_{st.steps}")
        st.regs[0] = res
        return

    if target == "mako_bq_try_empty_batch":
        bq, cfg, par, ef, out_sb = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, bq, _BQ_SIZE, True, obligations, f"te_q_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"te_c_0x{st.pc:x}")
        check_mem_access(st, par, _L2BINFO_SIZE, False, obligations, f"te_p_0x{st.pc:x}")
        check_mem_access(st, out_sb, _SBATCH_SIZE, True, obligations, f"te_o_0x{st.pc:x}")
        res = _TRY_EMPTY(bq, cfg, par, ef, out_sb)
        clobber_caller_saved(st, f"te_{st.steps}")
        st.regs[0] = res
        return

    raise AssertionError(f"unhandled call target: {target}")


def _bq_call_handler_nocopy_store(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_binfo_copy80":
        dst, src = st.regs[0], st.regs[1]
        check_mem_access(st, dst, _BINFO_SIZE, True, obligations, f"c80d_0x{st.pc:x}")
        check_mem_access(st, src, _BINFO_SIZE, False, obligations, f"c80s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c80_{st.steps}")
        return
    _bq_call_handler(st, target, obligations)




# 2. mako_bq_entry_copy176
def _setup_copy176(st: SymState) -> None:
    dst, src = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("dst", dst, bv64(_BQE_SIZE), writable=True),
        MemRegion("src", src, bv64(_BQE_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(dst, bv64(_BQE_SIZE), src, bv64(_BQE_SIZE)))


def _inv_copy176(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        s.regs[0] == e.regs[0],
        s.regs[1] == e.regs[1],
        s.sp == e.sp,
        z3.ULE(s.regs[2], bv64(_BQE_SIZE)),
        (s.regs[2] & bv64(15)) == bv64(0),
    )


def _var_copy176(_e: SymState, s: SymState) -> z3.BitVecRef:
    return z3.If(z3.UGT(bv64(_BQE_SIZE), s.regs[2]), bv64(_BQE_SIZE) - s.regs[2], bv64(0))


def _post_copy176(_e: SymState, _r: SymState) -> z3.BoolRef:
    return z3.BoolVal(True)


# 3. mako_bq_init
def _setup_bq_only(st: SymState) -> None:
    st.regions.append(MemRegion("bq", st.regs[0], bv64(_BQ_SIZE), writable=True))


def _post_bq_init(e: SymState, r: SymState) -> z3.BoolRef:
    bq = e.regs[0]
    return z3.And(
        load_le(r.mem, bq, 8) == bv64(0),
        load_le(r.mem, bq + bv64(8), 8) == bv64(0),
        load_le(r.mem, bq + bv64(16), 8) == bv64(0),
        load_le(r.mem, bq + bv64(24), 8) == bv64(0),
        load_le(r.mem, bq + bv64(32), 8) == bv64(0),
    )


# 4. mako_bq_reset
def _setup_bq_reset(st: SymState) -> None:
    bq, org = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("org", org, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(bq, bv64(_BQ_SIZE), org, bv64(_BINFO_SIZE)))


def _post_bq_reset(e: SymState, r: SymState) -> z3.BoolRef:
    bq, org = e.regs[0], e.regs[1]
    return z3.And(
        load_le(r.mem, bq, 8) == bv64(1),
        load_le(r.mem, bq + bv64(8), 8) == bv64(0),
        load_le(r.mem, bq + bv64(24), 8) == bv64(0),
        load_le(r.mem, bq + bv64(32), 8) == bv64(1),
        load_le(r.mem, bq + bv64(_BQ_ORIGIN), 8) == _L1_COPY_W0(org),
        load_le(r.mem, bq + bv64(_BQ_L1_BLOCKS), 8) == _L1_COPY_W0(org),
    )


# 5. mako_bq_l1_drop_prefix
def _setup_l1_drop(st: SymState) -> None:
    bq = st.regs[0]
    st.regions.append(MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True))
    st.path_conds.append(z3.ULE(load_le(st.mem, bq, 8), bv64(_BQ_L1_CAP)))


def _inv_l1_drop(e: SymState, s: SymState) -> z3.BoolRef:
    bq, drop = e.regs[0], e.regs[1]
    cnt = load_le(e.mem, bq, 8)
    rem = cnt - drop
    return z3.And(
        s.regs[19] == bq + bv64(_BQ_L1_BLOCKS),
        s.regs[20] == rem,
        s.regs[21] == (drop << bv64(6)) + (drop << bv64(4)),
        z3.ULE(s.regs[22], rem),
        z3.ULE(cnt, bv64(_BQ_L1_CAP)),
        z3.ULT(drop, cnt),
        load_le(s.mem, bq, 8) == rem,
        s.sp == e.sp - bv64(48),
        load_le(s.mem, s.sp, 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
        load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
        load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
        load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
        load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
    )


def _var_l1_drop(_e: SymState, s: SymState) -> z3.BitVecRef:
    return z3.If(z3.UGT(s.regs[20], s.regs[22]), s.regs[20] - s.regs[22], bv64(0))


def _post_l1_drop(e: SymState, r: SymState) -> z3.BoolRef:
    bq, drop = e.regs[0], e.regs[1]
    cnt = load_le(e.mem, bq, 8)
    exp = z3.If(drop == bv64(0), cnt, z3.If(z3.UGE(drop, cnt), bv64(0), cnt - drop))
    return load_le(r.mem, bq, 8) == exp


# 6. mako_bq_l1_append
def _setup_l1_append(st: SymState) -> None:
    bq, blk = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("blk", blk, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(bq, bv64(_BQ_SIZE), blk, bv64(_BINFO_SIZE)))


def _post_l1_append(e: SymState, r: SymState) -> z3.BoolRef:
    bq, blk = e.regs[0], e.regs[1]
    cnt = load_le(e.mem, bq, 8)
    prev = cnt - bv64(1)
    prev_off = (prev << bv64(6)) + (prev << bv64(4)) + bv64(_BQ_L1_BLOCKS)
    dup = z3.And(
        cnt != bv64(0),
        z3.ULE(cnt, bv64(_BQ_L1_CAP)),
        load_le(e.mem, bq + prev_off + bv64(64), 8) == load_le(e.mem, blk + bv64(64), 8),
    )
    return z3.If(
        z3.UGT(cnt, bv64(_BQ_L1_CAP)),
        z3.And(r.regs[0] == bv64(-14), load_le(r.mem, bq, 8) == cnt),
        z3.If(
            dup,
            z3.And(r.regs[0] == bv64(0), load_le(r.mem, bq, 8) == cnt),
            z3.If(
                z3.UGE(cnt, bv64(_BQ_L1_CAP)),
                z3.And(r.regs[0] == bv64(-14), load_le(r.mem, bq, 8) == cnt),
                z3.And(r.regs[0] == bv64(0), load_le(r.mem, bq, 8) == cnt + bv64(1)),
            ),
        ),
    )


# 7. mako_bq_apply_mask
def _inv_apply_mask(e: SymState, s: SymState) -> z3.BoolRef:
    bq = e.regs[0]
    cnt = load_le(e.mem, bq + bv64(8), 8)
    return z3.And(
        s.regs[19] == bq,
        s.regs[20] == e.regs[1],
        s.regs[21] == cnt,
        s.regs[24] == bq + bv64(_BQ_ENTRIES),
        z3.ULE(cnt, bv64(_BQ_BATCH_CAP)),
        z3.ULE(s.regs[23], s.regs[22]),
        z3.ULE(s.regs[22], cnt),
        s.sp == e.sp - bv64(64),
        load_le(s.mem, s.sp, 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
        load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
        load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
        load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
        load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        load_le(s.mem, s.sp + bv64(56), 8) == e.regs[24],
    )


def _var_apply_mask(_e: SymState, s: SymState) -> z3.BitVecRef:
    return z3.If(z3.UGT(s.regs[21], s.regs[22]), s.regs[21] - s.regs[22], bv64(0))


def _post_apply_mask(e: SymState, r: SymState) -> z3.BoolRef:
    bq = e.regs[0]
    cnt = load_le(e.mem, bq + bv64(8), 8)
    return z3.Implies(
        z3.ULE(cnt, bv64(_BQ_BATCH_CAP)),
        z3.ULE(load_le(r.mem, bq + bv64(8), 8), cnt),
    )


# 8. mako_bq_mux_update
def _setup_mux(st: SymState) -> None:
    bq, cfg = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(bq, bv64(_BQ_SIZE), cfg, bv64(_RCFG_SIZE)))


def _post_mux(e: SymState, r: SymState) -> z3.BoolRef:
    bq, cfg = e.regs[0], e.regs[1]
    has_org = load_le(e.mem, bq + bv64(32), 8)
    org_ts = load_le(e.mem, bq + bv64(_BQ_ORIGIN + 72), 8)
    old_mode = load_le(e.mem, bq + bv64(16), 8)
    old_cnt = load_le(e.mem, bq + bv64(8), 8)
    old_l1 = load_le(e.mem, bq, 8)
    new_mode = z3.If(_FORK_ACT(cfg, bv64(7), org_ts), bv64(1), bv64(0))
    return z3.If(
        has_org == bv64(0),
        z3.And(r.regs[0] == bv64(-13), load_le(r.mem, bq, 8) == old_l1),
        z3.And(
            r.regs[0] == new_mode,
            load_le(r.mem, bq, 8) == old_l1,
            load_le(r.mem, bq + bv64(16), 8) == new_mode,
            load_le(r.mem, bq + bv64(8), 8) == z3.If(new_mode == old_mode, old_cnt, bv64(0)),
        ),
    )


# 9. mako_bq_advance_origin
def _setup_adv_origin(st: SymState) -> None:
    bq, org = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("org", org, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(bq, bv64(_BQ_SIZE), org, bv64(_BINFO_SIZE)),
        z3.ULE(load_le(st.mem, bq, 8), bv64(_BQ_L1_CAP)),
    ])


def _post_adv_origin(e: SymState, r: SymState) -> z3.BoolRef:
    bq, org, par_l1 = e.regs[0], e.regs[1], e.regs[2]
    org_num = load_le(e.mem, org + bv64(64), 8)
    behind = z3.ULT(org_num, par_l1)
    return z3.And(
        load_le(r.mem, bq + bv64(32), 8) == bv64(1),
        load_le(r.mem, bq + bv64(_BQ_ORIGIN), 8) == _L1_COPY_W0(org),
        z3.If(
            behind,
            z3.And(r.regs[0] == bv64(1), load_le(r.mem, bq, 8) == bv64(0)),
            r.regs[0] == _L1_APP(bq, org),
        ),
    )


# 10a. mako_bq_copy_batch96
def _setup_copy96(st: SymState) -> None:
    dst, src = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("dst", dst, bv64(_SBATCH_SIZE), writable=True),
        MemRegion("src", src, bv64(_SBATCH_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(dst, bv64(_SBATCH_SIZE), src, bv64(_SBATCH_SIZE)))


def _post_copy96(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src = e.regs[0], e.regs[1]
    return z3.And(*[
        load_le(r.mem, dst + bv64(k), 8) == load_le(e.mem, src + bv64(k), 8)
        for k in range(0, _SBATCH_SIZE, 8)
    ])


# 10b. mako_bq_store_slot
def _setup_store_slot(st: SymState) -> None:
    bq, idx, batch = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("batch", batch, bv64(_SBATCH_SIZE), writable=False),
    ])
    st.path_conds.extend([
        z3.ULT(idx, bv64(_BQ_BATCH_CAP)),
        _disjoint(bq, bv64(_BQ_SIZE), batch, bv64(_SBATCH_SIZE)),
    ])


def _post_store_slot(_e: SymState, _r: SymState) -> z3.BoolRef:
    return z3.BoolVal(True)


# 11. mako_bq_add_batch
def _setup_add_batch(st: SymState) -> None:
    bq, batch, cfg, par = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("batch", batch, bv64(_SBATCH_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(bq, bv64(_BQ_SIZE), batch, bv64(_SBATCH_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), cfg, bv64(_RCFG_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), par, bv64(_L2BINFO_SIZE)),
    ])


def _post_add_batch(e: SymState, r: SymState) -> z3.BoolRef:
    bq, batch, cfg, par = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    has_org = load_le(e.mem, bq + bv64(32), 8)
    l1_cnt = load_le(e.mem, bq, 8)
    strict = load_le(e.mem, bq + bv64(16), 8)
    bcnt = load_le(e.mem, bq + bv64(8), 8)
    old_fl = load_le(e.mem, bq + bv64(24), 8)
    v = _VAL_SINGLE(batch, cfg, bq + bv64(_BQ_L1_BLOCKS), l1_cnt, par, bq + bv64(_BQ_ORIGIN))
    drop_cond = z3.Or(v == bv64(0), z3.And(v == bv64(3), strict != bv64(0)))
    return z3.If(
        z3.Or(has_org == bv64(0), l1_cnt == bv64(0)),
        z3.And(r.regs[0] == bv64(-1), load_le(r.mem, bq + bv64(8), 8) == bcnt),
        z3.If(
            drop_cond,
            z3.And(
                r.regs[0] == bv64(0),
                load_le(r.mem, bq + bv64(24), 8) == bv64(1),
                load_le(r.mem, bq + bv64(8), 8) == bcnt,
            ),
            z3.If(
                v == bv64(4),
                z3.And(
                    r.regs[0] == bv64(4),
                    load_le(r.mem, bq + bv64(24), 8) == old_fl,
                    load_le(r.mem, bq + bv64(8), 8) == bcnt,
                ),
                z3.If(
                    z3.UGE(bcnt, bv64(_BQ_BATCH_CAP)),
                    z3.And(r.regs[0] == bv64(-14), load_le(r.mem, bq + bv64(8), 8) == bcnt),
                    z3.And(r.regs[0] == v, load_le(r.mem, bq + bv64(8), 8) == bcnt + bv64(1)),
                ),
            ),
        ),
    )


# 12. mako_bq_check_empty_cond (pure register QF_BV)
def _post_empty_cond(e: SymState, r: SymState) -> z3.BoolRef:
    ep, sw, org, emp, pl1, nts, nep_ts, ssec = [e.regs[i] for i in range(8)]
    exp_ep = ep + sw
    ovf = z3.ULT(exp_ep, ep)
    forced = z3.And(
        z3.Not(ovf),
        z3.Or(z3.ULT(exp_ep, org), z3.And(exp_ep == org, emp != bv64(0))),
    )
    first_ep = z3.And(pl1 != bv64(-1), ep == pl1 + bv64(1))
    gen = z3.Or(z3.ULT(nts, nep_ts), ssec != bv64(0), first_ep)
    res = z3.If(z3.Not(forced), bv64(0), z3.If(gen, bv64(1), bv64(2)))
    return z3.And(r.regs[0] == res, r.mem.eq_mem(e.mem))


# 13. mako_bq_write_empty_sb
def _setup_write_empty(st: SymState) -> None:
    out_sb, par, ep = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("epoch", ep, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(out_sb, bv64(_SBATCH_SIZE), par, bv64(_L2BINFO_SIZE)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), ep, bv64(_BINFO_SIZE)),
    ])


def _post_write_empty(e: SymState, r: SymState) -> z3.BoolRef:
    out_sb, par, ep, nts = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    return z3.And(
        load_le(r.mem, out_sb, 8) == load_le(e.mem, par, 8),
        load_le(r.mem, out_sb + bv64(24), 8) == load_le(e.mem, par + bv64(24), 8),
        load_le(r.mem, out_sb + bv64(32), 8) == load_le(e.mem, ep, 8),
        load_le(r.mem, out_sb + bv64(56), 8) == load_le(e.mem, ep + bv64(24), 8),
        load_le(r.mem, out_sb + bv64(64), 8) == load_le(e.mem, ep + bv64(64), 8),
        load_le(r.mem, out_sb + bv64(72), 8) == nts,
        load_le(r.mem, out_sb + bv64(80), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(88), 8) == bv64(0),
    )


# 14a. mako_bq_eval_empty
def _setup_eval_empty(st: SymState) -> None:
    bq, cfg, par = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
    ])


def _post_eval_empty(e: SymState, r: SymState) -> z3.BoolRef:
    bq, cfg, par, ef, nts, pts = [e.regs[i] for i in range(6)]
    denim = z3.If(_FORK_ACT(cfg, bv64(10), nts), bv64(1), bv64(0))
    ssec = z3.If(nts == pts, denim, bv64(0))
    ec = _EMPTY_COND(
        load_le(e.mem, bq + bv64(_BQ_L1_BLOCKS + 64), 8),
        load_le(e.mem, cfg + bv64(104), 8),
        load_le(e.mem, bq + bv64(_BQ_ORIGIN + 64), 8),
        ef,
        load_le(e.mem, par + bv64(112), 8),
        nts,
        load_le(e.mem, bq + bv64(_BQ_L1_BLOCKS + _BINFO_SIZE + 72), 8),
        ssec,
    )
    return r.regs[0] == ec


# 14b. mako_bq_try_empty_batch
def _setup_try_empty(st: SymState) -> None:
    bq, cfg, par, out_sb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(bq, bv64(_BQ_SIZE), cfg, bv64(_RCFG_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), par, bv64(_L2BINFO_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), out_sb, bv64(_SBATCH_SIZE)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), cfg, bv64(_RCFG_SIZE)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), par, bv64(_L2BINFO_SIZE)),
    ])


def _post_try_empty(e: SymState, r: SymState) -> z3.BoolRef:
    bq, cfg, par, ef, out_sb = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    has_org = load_le(e.mem, bq + bv64(32), 8)
    l1_cnt = load_le(e.mem, bq, 8)
    ep_num = load_le(e.mem, bq + bv64(_BQ_L1_BLOCKS + 64), 8)
    par_l1 = load_le(e.mem, par + bv64(112), 8)
    ep_ok = z3.Or(par_l1 == ep_num, z3.And(ep_num != bv64(0), par_l1 == ep_num - bv64(1)))
    par_ts = load_le(e.mem, par + bv64(72), 8)
    bt = load_le(e.mem, cfg + bv64(88), 8)
    nts = par_ts + bt
    nts_ovf = z3.ULT(nts, par_ts)
    ec = _EVAL_EMPTY(bq, cfg, par, ef, nts, par_ts)
    return z3.If(
        z3.Or(has_org == bv64(0), l1_cnt == bv64(0)),
        r.regs[0] == bv64(-13),
        z3.If(
            z3.Not(ep_ok),
            r.regs[0] == bv64(-1),
            z3.If(
                nts_ovf,
                r.regs[0] == bv64(-2),
                z3.If(
                    z3.ULT(l1_cnt, bv64(2)),
                    r.regs[0] == bv64(-13),
                    z3.If(
                        ec == bv64(1),
                        z3.And(r.regs[0] == bv64(0), load_le(r.mem, out_sb + bv64(72), 8) == nts),
                        z3.If(
                            ec == bv64(2),
                            z3.And(
                                r.regs[0] == bv64(-13),
                                load_le(r.mem, bq, 8) == l1_cnt - bv64(1),
                            ),
                            z3.And(r.regs[0] == bv64(-13), load_le(r.mem, bq, 8) == l1_cnt),
                        ),
                    ),
                ),
            ),
        ),
    )


# 15. mako_bq_validate_slot
def _setup_val_slot(st: SymState) -> None:
    bq, idx, cfg, par = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(z3.ULT(idx, bv64(_BQ_BATCH_CAP)))


def _post_val_slot(e: SymState, r: SymState) -> z3.BoolRef:
    bq, idx, cfg, par = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    off = (idx << bv64(7)) + (idx << bv64(5)) + (idx << bv64(4)) + bv64(_BQ_ENTRIES)
    ent = bq + off
    l1_cnt = load_le(e.mem, bq, 8)
    return r.regs[0] == _VAL_SINGLE(
        ent, cfg, bq + bv64(_BQ_L1_BLOCKS), l1_cnt, par, ent + bv64(96)
    )


# 16. mako_bq_read_slot_batch
def _setup_read_slot(st: SymState) -> None:
    bq, idx, out_sb = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=False),
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
    ])
    st.path_conds.extend([
        z3.ULT(idx, bv64(_BQ_BATCH_CAP)),
        _disjoint(bq, bv64(_BQ_SIZE), out_sb, bv64(_SBATCH_SIZE)),
    ])


def _post_read_slot(e: SymState, r: SymState) -> z3.BoolRef:
    bq, idx, out_sb = e.regs[0], e.regs[1], e.regs[2]
    off = (idx << bv64(7)) + (idx << bv64(5)) + (idx << bv64(4)) + bv64(_BQ_ENTRIES)
    src = bq + off
    return z3.And(*[
        load_le(r.mem, out_sb + bv64(k), 8) == load_le(e.mem, src + bv64(k), 8)
        for k in range(0, _SBATCH_SIZE, 8)
    ])


# 17a. mako_bq_commit_mask
def _setup_commit_mask(st: SymState) -> None:
    st.regions.append(MemRegion("bq", st.regs[0], bv64(_BQ_SIZE), writable=True))
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(_BQ_BATCH_CAP)),
        z3.ULE(st.regs[3], st.regs[2]),
    ])


def _post_commit_mask(e: SymState, r: SymState) -> z3.BoolRef:
    bq, mask, cnt, tstart, flush = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    tail = ((bv64(1) << cnt) - bv64(1)) & ~((bv64(1) << tstart) - bv64(1))
    fmask = mask | tail
    return z3.And(
        load_le(r.mem, bq + bv64(8), 8) == _MASK_RES_CNT(bq, fmask),
        z3.Implies(flush != bv64(0), load_le(r.mem, bq + bv64(24), 8) == bv64(1)),
        z3.Implies(
            flush == bv64(0),
            load_le(r.mem, bq + bv64(24), 8) == load_le(e.mem, bq + bv64(24), 8),
        ),
    )


# 17b. mako_bq_scan_entries
def _setup_scan_entries(st: SymState) -> None:
    bq, cfg, par, out_sb = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("bq", bq, bv64(_BQ_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
    ])
    st.path_conds.extend([
        _disjoint(bq, bv64(_BQ_SIZE), cfg, bv64(_RCFG_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), par, bv64(_L2BINFO_SIZE)),
        _disjoint(bq, bv64(_BQ_SIZE), out_sb, bv64(_SBATCH_SIZE)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), cfg, bv64(_RCFG_SIZE)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), par, bv64(_L2BINFO_SIZE)),
        z3.ULE(load_le(st.mem, bq + bv64(8), 8), bv64(_BQ_BATCH_CAP)),
    ])


def _inv_scan_entries(e: SymState, s: SymState) -> z3.BoolRef:
    bq = e.regs[0]
    cnt = load_le(e.mem, bq + bv64(8), 8)
    return z3.And(
        s.regs[19] == bq,
        s.regs[20] == e.regs[1],
        s.regs[21] == e.regs[2],
        s.regs[22] == e.regs[3],
        s.regs[23] == cnt,
        s.regs[26] == load_le(e.mem, bq + bv64(16), 8),
        z3.ULE(cnt, bv64(_BQ_BATCH_CAP)),
        z3.ULE(s.regs[25], cnt),
        z3.Or(s.regs[27] == bv64(0), s.regs[27] == bv64(1)),
        s.sp == e.sp - bv64(96),
        load_le(s.mem, s.sp, 8) == e.regs[29],
        load_le(s.mem, s.sp + bv64(8), 8) == e.regs[30],
        load_le(s.mem, s.sp + bv64(16), 8) == e.regs[19],
        load_le(s.mem, s.sp + bv64(24), 8) == e.regs[20],
        load_le(s.mem, s.sp + bv64(32), 8) == e.regs[21],
        load_le(s.mem, s.sp + bv64(40), 8) == e.regs[22],
        load_le(s.mem, s.sp + bv64(48), 8) == e.regs[23],
        load_le(s.mem, s.sp + bv64(56), 8) == e.regs[24],
        load_le(s.mem, s.sp + bv64(64), 8) == e.regs[25],
        load_le(s.mem, s.sp + bv64(72), 8) == e.regs[26],
        load_le(s.mem, s.sp + bv64(80), 8) == e.regs[27],
        load_le(s.mem, s.sp + bv64(88), 8) == e.regs[28],
    )


def _var_scan_entries(_e: SymState, s: SymState) -> z3.BitVecRef:
    return z3.If(z3.UGT(s.regs[23], s.regs[25]), s.regs[23] - s.regs[25], bv64(0))


def _post_scan_entries(_e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(-13),
        r.regs[0] == bv64(-1),
    )


# 17c. mako_bq_pop_next
def _post_pop_next(e: SymState, r: SymState) -> z3.BoolRef:
    bq, cfg, par, ef, out_sb = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    has_org = load_le(e.mem, bq + bv64(32), 8)
    l1_cnt = load_le(e.mem, bq, 8)
    cnt = load_le(e.mem, bq + bv64(8), 8)
    sr = _SCAN_RES(bq, cfg, par, out_sb)
    return z3.If(
        z3.Or(has_org == bv64(0), l1_cnt == bv64(0)),
        r.regs[0] == bv64(-13),
        z3.If(
            z3.UGT(cnt, bv64(_BQ_BATCH_CAP)),
            r.regs[0] == bv64(-1),
            r.regs[0] == z3.If(sr == bv64(1), _TRY_EMPTY(bq, cfg, par, ef, out_sb), sr),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_bq_entry_copy176",
        setup=_setup_copy176,
        loops=(
            LoopInvariant(
                label=".Lbec_loop",
                invariant=_inv_copy176,
                variant=_var_copy176,
                havoc_regs=(2, 3, 4, 5, 6),
                havoc_mem=True,
            ),
        ),
        postcond=_post_copy176,
    )
)
register_spec(ProofSpec(name="mako_bq_init", setup=_setup_bq_only, postcond=_post_bq_init))
register_spec(
    ProofSpec(
        name="mako_bq_reset",
        setup=_setup_bq_reset,
        call_handler=_bq_call_handler,
        postcond=_post_bq_reset,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_l1_drop_prefix",
        setup=_setup_l1_drop,
        call_handler=_bq_call_handler_nocopy_store,
        loops=(
            LoopInvariant(
                label=".Lbld_loop",
                invariant=_inv_l1_drop,
                variant=_var_l1_drop,
                havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 29),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=_post_l1_drop,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_l1_append",
        setup=_setup_l1_append,
        call_handler=_bq_call_handler,
        postcond=_post_l1_append,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_apply_mask",
        setup=_setup_bq_only,
        call_handler=_bq_call_handler,
        loops=(
            LoopInvariant(
                label=".Lbam_loop",
                invariant=_inv_apply_mask,
                variant=_var_apply_mask,
                havoc_regs=tuple(range(18)) + (19, 20, 21, 22, 23, 24, 29),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=_post_apply_mask,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_mux_update",
        setup=_setup_mux,
        call_handler=_bq_call_handler,
        postcond=_post_mux,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_advance_origin",
        setup=_setup_adv_origin,
        call_handler=_bq_call_handler,
        postcond=_post_adv_origin,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_copy_batch96",
        setup=_setup_copy96,
        postcond=_post_copy96,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_store_slot",
        setup=_setup_store_slot,
        call_handler=_bq_call_handler_nocopy_store,
        postcond=_post_store_slot,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_add_batch",
        setup=_setup_add_batch,
        call_handler=_bq_call_handler,
        postcond=_post_add_batch,
    )
)
register_spec(ProofSpec(name="mako_bq_check_empty_cond", postcond=_post_empty_cond))
register_spec(
    ProofSpec(
        name="mako_bq_write_empty_sb",
        setup=_setup_write_empty,
        postcond=_post_write_empty,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_eval_empty",
        setup=_setup_eval_empty,
        call_handler=_bq_call_handler,
        postcond=_post_eval_empty,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_try_empty_batch",
        setup=_setup_try_empty,
        call_handler=_bq_call_handler,
        postcond=_post_try_empty,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_validate_slot",
        setup=_setup_val_slot,
        call_handler=_bq_call_handler,
        postcond=_post_val_slot,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_read_slot_batch",
        setup=_setup_read_slot,
        postcond=_post_read_slot,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_commit_mask",
        setup=_setup_commit_mask,
        call_handler=_bq_call_handler,
        postcond=_post_commit_mask,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_scan_entries",
        setup=_setup_scan_entries,
        call_handler=_bq_call_handler,
        loops=(
            LoopInvariant(
                label=".Lbse_loop",
                invariant=_inv_scan_entries,
                variant=_var_scan_entries,
                havoc_regs=tuple(range(29)),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=_post_scan_entries,
    )
)
register_spec(
    ProofSpec(
        name="mako_bq_pop_next",
        setup=_setup_try_empty,
        call_handler=_bq_call_handler,
        postcond=_post_pop_next,
    )
)
