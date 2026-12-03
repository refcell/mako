"""Formal Z3 machine-code specifications for src/batcher/service/parity.S."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_NOT_FOUND = -13

BSNP_NUMBER = 0
BSNP_TIMESTAMP = 8
BSNP_TX_PTR = 16
BSNP_TX_COUNT = 24
BSNP_HASH = 32
BSNP_PARENT_HASH = 64
BSNP_SIZE = 96

PCO_KIND = 0
PCO_MISMATCH_FLAGS = 8
PCO_FIRST_TX_IDX = 16
PCO_NUMBER = 24
PCO_SIZE = 32

PCO_MATCH = 0
PCO_MISMATCH = 1
PCO_MISSING_SEQ = 2
PCO_MISSING_VAL = 3
PCO_MISSING_BOTH = 4

PMON_START_BLOCK = 0
PMON_NEXT_BLOCK = 8
PMON_MAX_PER_TICK = 16
PMON_SEQ_UNSAFE = 24
PMON_SEQ_SAFE = 32
PMON_VAL_UNSAFE = 40
PMON_VAL_SAFE = 48
PMON_CHECKED = 56
PMON_MATCHES = 64
PMON_MISMATCHES = 72
PMON_MISSING = 80
PMON_DIVERGENCE = 88
PMON_LAST_CHECKED = 96
PMON_LAST_MATCH = 104
PMON_LAST_MISMATCH = 112
PMON_FETCH_ERRORS = 120
PMON_SIZE = 128

BSEQ_MAX = 16
BSEQ_ST_ACTIVE = 1
BSEQ_COUNT = 0
BSEQ_LEADER = 8
BSEQ_ACTIVE_MASK = 16
BSEQ_SPLIT_BRAIN_CNT = 24
BSEQ_FAILOVER_CNT = 32
BSEQ_NO_LEADER_CNT = 40
BSEQ_REFRESH_CNT = 48
BSEQ_HEALTH_STATES = 56
BSEQ_SIZE = 192

U64_MAX = z3.BitVecVal((1 << 64) - 1, 64)


def _u64(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def _sat_inc(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(v == U64_MAX, U64_MAX, v + bv64(1))


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), U64_MAX, s)


def _sat_sub(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), bv64(0), a - b)


def _min_u(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), a, b)


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(length, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - length),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"spmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


# 1. mako_bpar_hash32_eq
def _setup_hash32(st: SymState) -> None:
    a, b = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = a, b
    st.regions.extend([
        MemRegion("a", a, bv64(32), writable=False),
        MemRegion("b", b, bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bpar_hash32_eq",
    setup=_setup_hash32,
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        z3.And(*[
            entry.mem.load(entry.regs[0] + bv64(i * 8), 8)
            == entry.mem.load(entry.regs[1] + bv64(i * 8), 8)
            for i in range(4)
        ]),
        bv64(1),
        bv64(0),
    ),
))


# 2. mako_bpar_first_tx_mismatch
def _setup_ftx(st: SymState) -> None:
    a_txs, b_txs = bv64(0x100000), bv64(0x400000)
    a_cnt, b_cnt = _u64("a_cnt"), _u64("b_cnt")
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = a_txs, a_cnt, b_txs, b_cnt
    st.regions.extend([
        MemRegion("a_txs", a_txs, a_cnt * bv64(32), writable=False),
        MemRegion("b_txs", b_txs, b_cnt * bv64(32), writable=False),
    ])


def _ch_ftx(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bpar_hash32_eq":
        tag = f"heq_{st.steps}"
        _chk(st, st.regs[0], bv64(32), False, obs, tag + "_a", "a_txs")
        _chk(st, st.regs[1], bv64(32), False, obs, tag + "_b", "b_txs")
        clobber_caller_saved(st, tag)
        eq = _u64(tag + "_r")
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return True
    return False


def _inv_ftx(init: SymState, st: SymState) -> z3.BoolRef:
    min_c = _min_u(init.regs[1], init.regs[3])
    sp_e = init.sp - bv64(80)
    return z3.And(
        st.sp == sp_e,
        st.regs[29] == sp_e,
        st.regs[19] == init.regs[0],
        st.regs[20] == init.regs[1],
        st.regs[21] == init.regs[2],
        st.regs[22] == init.regs[3],
        st.regs[23] == min_c,
        z3.ULE(st.regs[24], min_c),
        st.mem.load(sp_e + bv64(0), 8) == init.regs[29],
        st.mem.load(sp_e + bv64(8), 8) == init.regs[30],
        st.mem.load(sp_e + bv64(16), 8) == init.regs[19],
        st.mem.load(sp_e + bv64(24), 8) == init.regs[20],
        st.mem.load(sp_e + bv64(32), 8) == init.regs[21],
        st.mem.load(sp_e + bv64(40), 8) == init.regs[22],
        st.mem.load(sp_e + bv64(48), 8) == init.regs[23],
        st.mem.load(sp_e + bv64(56), 8) == init.regs[24],
        st.mem.load(sp_e + bv64(64), 8) == init.regs[25],
        st.mem.load(sp_e + bv64(72), 8) == init.regs[26],
    )


register_spec(ProofSpec(
    name="mako_bpar_first_tx_mismatch",
    setup=_setup_ftx,
    precond=lambda st: z3.And(z3.ULE(st.regs[1], bv64(65536)), z3.ULE(st.regs[3], bv64(65536))),
    postcond=lambda entry, ret: z3.Or(
        ret.regs[0] == U64_MAX,
        z3.ULE(ret.regs[0], _min_u(entry.regs[1], entry.regs[3])),
    ),
    call_handler=_ch_ftx,
    loops=[
        LoopInvariant(
            label=".Lbpf_loop",
            invariant=_inv_ftx,
            variant=lambda _init, st: st.regs[23] - st.regs[24],
            havoc_regs=tuple(range(16)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        )
    ],
))


# 3. mako_bpar_diff_fields
def _setup_diff(st: SymState) -> None:
    seq, val, ftx = bv64(0x100000), bv64(0x110000), bv64(0x120000)
    st.regs[0], st.regs[1], st.regs[2] = seq, val, ftx
    st.regions.extend([
        MemRegion("seq", seq, bv64(BSNP_SIZE), writable=False),
        MemRegion("val", val, bv64(BSNP_SIZE), writable=False),
        MemRegion("ftx", ftx, bv64(8), writable=True),
    ])


def _ch_diff(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"df_{st.steps}"
    if callee == "mako_bpar_hash32_eq":
        _chk(st, st.regs[0], bv64(32), False, obs, tag + "_s", "seq")
        _chk(st, st.regs[1], bv64(32), False, obs, tag + "_v", "val")
        clobber_caller_saved(st, tag)
        r = _u64(tag + "_r")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if callee == "mako_channel_load_u64":
        rname = "seq" if z3.is_true(z3.simplify(st.regs[0] == bv64(0x100000))) else "val"
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag, rname)
        clobber_caller_saved(st, tag)
        st.regs[0] = _u64(tag + "_ld")
        return True
    if callee == "mako_bpar_first_tx_mismatch":
        clobber_caller_saved(st, tag)
        st.regs[0] = _u64(tag + "_ftx")
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "ftx")
        _havoc(st, 80)
        clobber_caller_saved(st, tag)
        return True
    return False


register_spec(ProofSpec(
    name="mako_bpar_diff_fields",
    setup=_setup_diff,
    postcond=lambda _e, ret: z3.And(
        (ret.regs[0] & bv64(1)) == bv64(1), z3.ULE(ret.regs[0], bv64(31))
    ),
    call_handler=_ch_diff,
))


# 4. mako_bpar_compare_snaps
def _setup_cmp(st: SymState) -> None:
    seq, val, num = _u64("seq_p"), _u64("val_p"), _u64("num")
    out = bv64(0x140000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = seq, val, num, out
    st.regions.extend([
        MemRegion("seq", bv64(0x100000), bv64(BSNP_SIZE), writable=False),
        MemRegion("val", bv64(0x110000), bv64(BSNP_SIZE), writable=False),
        MemRegion("out", out, bv64(PCO_SIZE), writable=True),
    ])


def _ch_cmp(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"cmp_{st.steps}"
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "out")
        _havoc(st, 64)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_bpar_hash32_eq":
        _chk(st, st.regs[0], bv64(32), False, obs, tag + "_s", "seq")
        _chk(st, st.regs[1], bv64(32), False, obs, tag + "_v", "val")
        clobber_caller_saved(st, tag)
        r = _u64(tag + "_r")
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if callee == "mako_bpar_diff_fields":
        _chk(st, st.regs[0], bv64(BSNP_SIZE), False, obs, tag + "_s", "seq")
        _chk(st, st.regs[1], bv64(BSNP_SIZE), False, obs, tag + "_v", "val")
        _chk(st, st.regs[2], bv64(8), True, obs, tag + "_o", "out")
        _havoc(st, 64)
        clobber_caller_saved(st, tag)
        f = _u64(tag + "_f")
        st.path_conds.append(z3.And((f & bv64(1)) == bv64(1), z3.ULE(f, bv64(31))))
        st.regs[0] = f
        return True
    return False


register_spec(ProofSpec(
    name="mako_bpar_compare_snaps",
    setup=_setup_cmp,
    precond=lambda st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(0x110000)),
    ),
    postcond=lambda entry, ret: z3.And(
        z3.Implies(
            z3.And(entry.regs[0] == bv64(0), entry.regs[1] == bv64(0)),
            ret.regs[0] == bv64(PCO_MISSING_BOTH),
        ),
        z3.Implies(
            z3.And(entry.regs[0] == bv64(0), entry.regs[1] != bv64(0)),
            ret.regs[0] == bv64(PCO_MISSING_SEQ),
        ),
        z3.Implies(
            z3.And(entry.regs[0] != bv64(0), entry.regs[1] == bv64(0)),
            ret.regs[0] == bv64(PCO_MISSING_VAL),
        ),
        z3.Implies(
            z3.And(entry.regs[0] != bv64(0), entry.regs[1] != bv64(0)),
            z3.Or(ret.regs[0] == bv64(PCO_MATCH), ret.regs[0] == bv64(PCO_MISMATCH)),
        ),
    ),
    call_handler=_ch_cmp,
))


# 5. mako_bpar_init
def _setup_bpar_init(st: SymState) -> None:
    st.regs[0], st.regs[1], st.regs[2] = _u64("mon"), _u64("start"), _u64("mpt")
    st.regions.extend([MemRegion("mon", bv64(0x100000), bv64(PMON_SIZE), writable=True)])


def _ch_bpar_init(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"bi_{st.steps}"
    if callee == "mako_batcher_memzero":
        _chk(st, st.regs[0], st.regs[1], True, obs, tag, "mon")
        _havoc(st, 48)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "mon")
        _havoc(st, 48)
        clobber_caller_saved(st, tag)
        return True
    return False


register_spec(ProofSpec(
    name="mako_bpar_init",
    setup=_setup_bpar_init,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        z3.And(entry.regs[0] != bv64(0), entry.regs[2] != bv64(0)),
        bv64(MAKO_OK),
        bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_ch_bpar_init,
))


# 6. mako_bpar_backlog
def _setup_backlog(st: SymState) -> None:
    mon = bv64(0x100000)
    st.regs[0], st.regs[1], st.regs[2] = mon, _u64("su"), _u64("vs")
    st.regions.extend([MemRegion("mon", mon, bv64(PMON_SIZE), writable=False)])


register_spec(ProofSpec(
    name="mako_bpar_backlog",
    setup=_setup_backlog,
    postcond=lambda entry, ret: ret.regs[0] == _sat_sub(
        _sat_add(_min_u(entry.regs[1], entry.regs[2]), bv64(1)),
        entry.mem.load(entry.regs[0] + bv64(PMON_NEXT_BLOCK), 8),
    ),
))


# 7. mako_bpar_plan_tick
def _setup_plan_tick(st: SymState) -> None:
    mon, fout, lout = bv64(0x100000), bv64(0x110000), bv64(0x120000)
    st.regs[0] = mon
    st.regs[1], st.regs[2], st.regs[3], st.regs[4] = _u64("su"), _u64("ss"), _u64("vu"), _u64("vs")
    st.regs[5], st.regs[6] = fout, lout
    st.regions.extend([
        MemRegion("mon", mon, bv64(PMON_SIZE), writable=True),
        MemRegion("fout", fout, bv64(8), writable=True),
        MemRegion("lout", lout, bv64(8), writable=True),
    ])


def _post_plan_tick(entry: SymState, ret: SymState) -> z3.BoolRef:
    comp = _min_u(entry.regs[1], entry.regs[4])
    nxt = entry.mem.load(entry.regs[0] + bv64(PMON_NEXT_BLOCK), 8)
    mpt = entry.mem.load(entry.regs[0] + bv64(PMON_MAX_PER_TICK), 8)
    zero_case = z3.Or(mpt == bv64(0), z3.ULT(comp, nxt))
    lim = _sat_add(nxt, mpt - bv64(1))
    last = _min_u(comp, lim)
    cnt = (last - nxt) + bv64(1)
    return z3.And(
        ret.mem.load(entry.regs[0] + bv64(PMON_SEQ_UNSAFE), 8) == entry.regs[1],
        ret.mem.load(entry.regs[0] + bv64(PMON_VAL_SAFE), 8) == entry.regs[4],
        ret.mem.load(entry.regs[5], 8) == nxt,
        z3.If(
            zero_case,
            z3.And(ret.regs[0] == bv64(0), ret.mem.load(entry.regs[6], 8) == bv64(0)),
            z3.And(
                ret.regs[0] == cnt,
                z3.UGE(ret.regs[0], bv64(1)),
                z3.ULE(ret.regs[0], mpt),
                ret.mem.load(entry.regs[6], 8) == last,
                z3.ULE(nxt, last),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_bpar_plan_tick",
    setup=_setup_plan_tick,
    postcond=_post_plan_tick,
))


# 8. mako_bpar_record_result
def _setup_rec_res(st: SymState) -> None:
    mon, res = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = mon, res
    st.regions.extend([
        MemRegion("mon", mon, bv64(PMON_SIZE), writable=True),
        MemRegion("res", res, bv64(PCO_SIZE), writable=False),
    ])


def _post_rec_res(entry: SymState, ret: SymState) -> z3.BoolRef:
    mon, res = entry.regs[0], entry.regs[1]
    kind = entry.mem.load(res + bv64(PCO_KIND), 8)
    num = entry.mem.load(res + bv64(PCO_NUMBER), 8)
    old_div = entry.mem.load(mon + bv64(PMON_DIVERGENCE), 8)
    new_div = ret.mem.load(mon + bv64(PMON_DIVERGENCE), 8)
    nxt = _sat_inc(num)
    return z3.And(
        ret.regs[0] == nxt,
        ret.mem.load(mon + bv64(PMON_NEXT_BLOCK), 8) == nxt,
        z3.Implies(old_div == bv64(1), new_div == bv64(1)),
        z3.Implies(kind == bv64(PCO_MISMATCH), new_div == bv64(1)),
        z3.Implies(kind != bv64(PCO_MISMATCH), new_div == old_div),
        z3.Implies(
            kind == bv64(PCO_MATCH),
            ret.mem.load(mon + bv64(PMON_MATCHES), 8)
            == _sat_inc(entry.mem.load(mon + bv64(PMON_MATCHES), 8)),
        ),
        z3.Implies(
            kind == bv64(PCO_MISMATCH),
            ret.mem.load(mon + bv64(PMON_MISMATCHES), 8)
            == _sat_inc(entry.mem.load(mon + bv64(PMON_MISMATCHES), 8)),
        ),
        z3.Implies(
            z3.And(kind != bv64(PCO_MATCH), kind != bv64(PCO_MISMATCH)),
            ret.mem.load(mon + bv64(PMON_MISSING), 8)
            == _sat_inc(entry.mem.load(mon + bv64(PMON_MISSING), 8)),
        ),
    )


register_spec(ProofSpec(
    name="mako_bpar_record_result",
    setup=_setup_rec_res,
    postcond=_post_rec_res,
))


# 9. mako_bpar_record_fetch_err
def _setup_ferr(st: SymState) -> None:
    mon = bv64(0x100000)
    st.regs[0] = mon
    st.regions.extend([MemRegion("mon", mon, bv64(PMON_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_bpar_record_fetch_err",
    setup=_setup_ferr,
    postcond=lambda entry, ret: z3.And(
        ret.regs[0] == _sat_inc(entry.mem.load(entry.regs[0] + bv64(PMON_FETCH_ERRORS), 8)),
        ret.mem.load(entry.regs[0] + bv64(PMON_FETCH_ERRORS), 8) == ret.regs[0],
        ret.mem.load(entry.regs[0] + bv64(PMON_NEXT_BLOCK), 8)
        == entry.mem.load(entry.regs[0] + bv64(PMON_NEXT_BLOCK), 8),
    ),
))


# 10. mako_bseq_init
def _setup_bseq_init(st: SymState) -> None:
    st.regs[0], st.regs[1] = _u64("set"), _u64("cnt")
    st.regions.extend([MemRegion("set", bv64(0x100000), bv64(BSEQ_SIZE), writable=True)])


def _ch_bseq_init(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"si_{st.steps}"
    if callee == "mako_batcher_memzero":
        _chk(st, st.regs[0], st.regs[1], True, obs, tag, "set")
        _havoc(st, 32)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "set")
        _havoc(st, 32)
        clobber_caller_saved(st, tag)
        return True
    return False


register_spec(ProofSpec(
    name="mako_bseq_init",
    setup=_setup_bseq_init,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        z3.And(
            entry.regs[0] != bv64(0),
            z3.UGE(entry.regs[1], bv64(1)),
            z3.ULE(entry.regs[1], bv64(BSEQ_MAX)),
        ),
        bv64(MAKO_OK),
        bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_ch_bseq_init,
))


# 11. mako_bseq_leader
def _setup_leader(st: SymState) -> None:
    s = bv64(0x100000)
    st.regs[0] = s
    st.regions.extend([MemRegion("set", s, bv64(BSEQ_SIZE), writable=False)])


register_spec(ProofSpec(
    name="mako_bseq_leader",
    setup=_setup_leader,
    postcond=lambda entry, ret: ret.regs[0] == entry.mem.load(entry.regs[0] + bv64(BSEQ_LEADER), 8),
))


# 12. mako_bseq_endpoint_state
def _setup_ep_st(st: SymState) -> None:
    s = bv64(0x100000)
    st.regs[0], st.regs[1] = s, _u64("idx")
    st.regions.extend([MemRegion("set", s, bv64(BSEQ_SIZE), writable=False)])


def _post_ep_st(entry: SymState, ret: SymState) -> z3.BoolRef:
    cnt = entry.mem.load(entry.regs[0] + bv64(BSEQ_COUNT), 8)
    idx = entry.regs[1]
    in_b = z3.And(z3.ULE(cnt, bv64(BSEQ_MAX)), z3.ULT(idx, cnt))
    return ret.regs[0] == z3.If(
        in_b,
        entry.mem.load(entry.regs[0] + bv64(BSEQ_HEALTH_STATES) + (idx << 3), 8),
        bv64(0),
    )


register_spec(ProofSpec(
    name="mako_bseq_endpoint_state",
    setup=_setup_ep_st,
    postcond=_post_ep_st,
))


# 13. mako_bseq_refresh_leader
def _setup_refresh(st: SymState) -> None:
    s, probes = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1], st.regs[2] = s, probes, _u64("pcnt")
    st.regions.extend([
        MemRegion("set", s, bv64(BSEQ_SIZE), writable=True),
        MemRegion("probes", probes, bv64(BSEQ_MAX * 8), writable=False),
    ])


def _inv_refresh(init: SymState, st: SymState) -> z3.BoolRef:
    s = init.regs[0]
    cnt = init.mem.load(s + bv64(BSEQ_COUNT), 8)
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == s,
        st.regs[1] == init.regs[1],
        st.regs[2] == cnt,
        st.regs[3] == cnt,
        z3.UGE(cnt, bv64(1)),
        z3.ULE(cnt, bv64(BSEQ_MAX)),
        z3.ULE(st.regs[4], cnt),
        z3.ULE(st.regs[6], st.regs[4]),
        z3.Implies(st.regs[6] == bv64(0), st.regs[7] == U64_MAX),
        z3.Implies(st.regs[6] != bv64(0), z3.ULT(st.regs[7], st.regs[4])),
        st.regs[9] == bv64(1),
        st.regs[11] == s + bv64(BSEQ_HEALTH_STATES),
        st.mem.load(s + bv64(BSEQ_LEADER), 8) == init.mem.load(s + bv64(BSEQ_LEADER), 8),
        st.mem.load(s + bv64(BSEQ_COUNT), 8) == cnt,
        st.mem.load(s + bv64(BSEQ_REFRESH_CNT), 8) == init.mem.load(s + bv64(BSEQ_REFRESH_CNT), 8),
        st.mem.load(s + bv64(BSEQ_NO_LEADER_CNT), 8)
        == init.mem.load(s + bv64(BSEQ_NO_LEADER_CNT), 8),
    )


def _post_refresh(entry: SymState, ret: SymState) -> z3.BoolRef:
    s = entry.regs[0]
    cnt = entry.mem.load(s + bv64(BSEQ_COUNT), 8)
    valid = z3.And(z3.UGE(cnt, bv64(1)), z3.ULE(cnt, bv64(BSEQ_MAX)), entry.regs[2] == cnt)
    r = ret.regs[0]
    return z3.If(
        z3.Not(valid),
        r == bv64(MAKO_ERR_INVALID),
        z3.Or(
            z3.And(
                r == bv64(MAKO_ERR_NOT_FOUND),
                ret.mem.load(s + bv64(BSEQ_LEADER), 8) == entry.mem.load(s + bv64(BSEQ_LEADER), 8),
            ),
            z3.And(
                z3.ULT(r, cnt),
                ret.mem.load(s + bv64(BSEQ_LEADER), 8) == r,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_bseq_refresh_leader",
    setup=_setup_refresh,
    postcond=_post_refresh,
    loops=[
        LoopInvariant(
            ".Lbsr_loop",
            _inv_refresh,
            lambda _init, st: st.regs[3] - st.regs[4],
            havoc_regs=[4, 5, 6, 7, 8, 10],
            havoc_mem=True,
        )
    ],
))
