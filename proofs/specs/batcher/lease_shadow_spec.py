"""Formal Z3 machine-code specifications for src/batcher/encoder/lease_shadow.S."""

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
MAKO_ERR_FULL = -14

BLEA_CAP = 32
BLEA_MAX_LEASE = 6
BLEA_COUNT = 0
BLEA_NEXT_ID = 8
BLEA_NEXT_SUB_ID = 16
BLEA_READY_BLOBS = 24
BLEA_PENDING = 32
BLEA_CONFIRMED = 40
BLEA_ENTRIES = 48
BLEE_SIZE = 48
BLEA_SIZE = BLEA_ENTRIES + BLEA_CAP * BLEE_SIZE

BSHD_BATCH_OVERHEAD = 70
BSHD_RATIO_MIN = 3277
BSHD_RATIO_MAX = 39322
BSHD_DEFAULT_RATIO = 19661
BSHD_RATIO_Q15 = 0
BSHD_TARGET_OUT = 8
BSHD_ACCUM_RAW = 16
BSHD_ACCUM_EST_DA = 24
BSHD_LAST_ACTUAL_RAW = 32
BSHD_LAST_ACTUAL_COMP = 40
BSHD_SAMPLES = 48
BSHD_BLOCKS = 56
BSHD_SIZE = 64

U64_MAX = z3.BitVecVal((1 << 64) - 1, 64)


def _u64(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def _min_u(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), a, b)


def _sat_inc(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(v == U64_MAX, U64_MAX, v + bv64(1))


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
        z3.Array(f"ls_mem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


# 1. mako_blease_init
def _setup_li(st: SymState) -> None:
    st.regs[0] = _u64("l")
    st.regions.extend([MemRegion("l", bv64(0x100000), bv64(BLEA_SIZE), writable=True)])


def _ch_li(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_batcher_memzero":
        tag = f"li_{st.steps}"
        _chk(st, st.regs[0], st.regs[1], True, obs, tag, "l")
        _havoc(st, 16)
        clobber_caller_saved(st, tag)
        return True
    return False


register_spec(ProofSpec(
    name="mako_blease_init",
    setup=_setup_li,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        entry.regs[0] != bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)
    ),
    call_handler=_ch_li,
))


# 2. mako_blease_clear
def _setup_lc(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0] = l
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_blease_clear",
    setup=_setup_lc,
    postcond=lambda entry, ret: z3.And(
        ret.mem.load(entry.regs[0] + bv64(BLEA_COUNT), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BLEA_READY_BLOBS), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BLEA_PENDING), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BLEA_CONFIRMED), 8) == bv64(0),
        # Monotonic IDs preserved across clear (exact artifact.rs!)
        ret.mem.load(entry.regs[0] + bv64(BLEA_NEXT_ID), 8)
        == entry.mem.load(entry.regs[0] + bv64(BLEA_NEXT_ID), 8),
        ret.mem.load(entry.regs[0] + bv64(BLEA_NEXT_SUB_ID), 8)
        == entry.mem.load(entry.regs[0] + bv64(BLEA_NEXT_SUB_ID), 8),
    ),
))


# 3. mako_blease_push
def _setup_lp(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0] = l
    st.regs[1], st.regs[2], st.regs[3], st.regs[4] = (
        _u64("tag"), _u64("fl"), _u64("fc"), _u64("by")
    )
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=True)])


def _post_lp(entry: SymState, ret: SymState) -> z3.BoolRef:
    l = entry.regs[0]
    cnt = entry.mem.load(l + bv64(BLEA_COUNT), 8)
    nid = entry.mem.load(l + bv64(BLEA_NEXT_ID), 8)
    return z3.If(
        z3.UGE(cnt, bv64(BLEA_CAP)),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
        z3.And(
            ret.regs[0] == nid,
            ret.mem.load(l + bv64(BLEA_COUNT), 8) == cnt + bv64(1),
            ret.mem.load(l + bv64(BLEA_NEXT_ID), 8) == _sat_inc(nid),
        ),
    )


register_spec(ProofSpec(
    name="mako_blease_push",
    setup=_setup_lp,
    postcond=_post_lp,
))


# 4a. mako_blease_plan_lease
def _setup_lpl(st: SymState) -> None:
    l, oids = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1], st.regs[2] = l, _u64("mb"), oids
    st.regions.extend([
        MemRegion("l", l, bv64(BLEA_SIZE), writable=False),
        MemRegion("oids", oids, bv64(BLEA_MAX_LEASE * 8), writable=True),
    ])


def _inv_lpl_find(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[2] == init.regs[2],
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BLEA_MAX_LEASE)),
        z3.ULE(st.regs[3], bv64(BLEA_CAP)),
        st.regs[5] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[6], st.regs[3]),
        st.regs[7] == bv64(BLEE_SIZE),
    )


def _inv_lpl_bscan(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[2] == init.regs[2],
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BLEA_MAX_LEASE)),
        z3.ULE(st.regs[3], bv64(BLEA_CAP)),
        st.regs[5] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[6], st.regs[3]),
        st.regs[7] == bv64(BLEE_SIZE),
        z3.ULT(st.regs[10], st.regs[1]),
        st.regs[11] == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_blease_plan_lease",
    setup=_setup_lpl,
    postcond=lambda entry, ret: z3.ULE(ret.regs[0], bv64(BLEA_MAX_LEASE)),
    loops=[
        LoopInvariant(
            label=".Lblpl_find",
            invariant=_inv_lpl_find,
            variant=lambda _init, st: st.regs[3] - st.regs[6],
            havoc_regs=(6, 8, 9),
        ),
        LoopInvariant(
            label=".Lblpl_bscan",
            invariant=_inv_lpl_bscan,
            variant=lambda _init, st: st.regs[3] - st.regs[6],
            havoc_regs=(6, 8, 9, 10, 11),
            havoc_mem=True,
        ),
    ],
))


# 4b. mako_blease_commit_lease
def _setup_lcl(st: SymState) -> None:
    l, oids, osub = bv64(0x100000), bv64(0x110000), bv64(0x120000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = l, _u64("rl"), oids, osub
    st.regions.extend([
        MemRegion("l", l, bv64(BLEA_SIZE), writable=True),
        MemRegion("oids", oids, bv64(BLEA_MAX_LEASE * 8), writable=True),
        MemRegion("osub", osub, bv64(8), writable=True),
    ])


def _inv_lcl(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[2] == init.regs[2],
        st.regs[3] == init.regs[3],
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(BLEA_MAX_LEASE)),
        st.regs[8] == init.regs[0] + bv64(BLEA_ENTRIES),
        st.regs[9] == bv64(BLEE_SIZE),
        z3.ULE(st.regs[10], st.regs[1]),
        z3.ULE(st.regs[11], st.regs[10]),
    )


register_spec(ProofSpec(
    name="mako_blease_commit_lease",
    setup=_setup_lcl,
    postcond=lambda entry, ret: z3.And(
        ret.regs[0] == _min_u(entry.regs[1], bv64(BLEA_MAX_LEASE)),
        z3.ULE(ret.regs[0], bv64(BLEA_MAX_LEASE)),
    ),
    loops=[
        LoopInvariant(
            label=".Lblcl_loop",
            invariant=_inv_lcl,
            variant=lambda _init, st: st.regs[1] - st.regs[10],
            havoc_regs=(10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        ),
    ],
))


# 4c. mako_blease_lease
def _setup_ll(st: SymState) -> None:
    l, oids, osub = bv64(0x100000), bv64(0x110000), bv64(0x120000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = l, _u64("mb"), oids, osub
    st.regions.extend([
        MemRegion("l", l, bv64(BLEA_SIZE), writable=True),
        MemRegion("oids", oids, bv64(BLEA_MAX_LEASE * 8), writable=True),
        MemRegion("osub", osub, bv64(8), writable=True),
    ])


def _ch_ll(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"ll_{st.steps}"
    if callee == "mako_blease_plan_lease":
        _chk(st, st.regs[0], bv64(BLEA_SIZE), False, obs, tag + "_l", "l")
        _chk(st, st.regs[2], bv64(BLEA_MAX_LEASE * 8), True, obs, tag + "_o", "oids")
        _havoc(st, 48)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"pl_{st.steps}", 64)
        st.path_conds.append(z3.ULE(st.regs[0], bv64(BLEA_MAX_LEASE)))
        return True
    if callee == "mako_blease_commit_lease":
        _chk(st, st.regs[0], bv64(BLEA_SIZE), True, obs, tag + "_l", "l")
        _chk(st, st.regs[2], bv64(BLEA_MAX_LEASE * 8), True, obs, tag + "_o", "oids")
        _chk(st, st.regs[3], bv64(8), True, obs, tag + "_s", "osub")
        rl = st.regs[1]
        _havoc(st, 48)
        clobber_caller_saved(st, tag)
        st.regs[0] = rl
        return True
    return False


register_spec(ProofSpec(
    name="mako_blease_lease",
    setup=_setup_ll,
    postcond=lambda entry, ret: z3.ULE(ret.regs[0], bv64(BLEA_MAX_LEASE)),
    call_handler=_ch_ll,
))


# 5. mako_blease_confirm_sub
def _setup_lcs(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0], st.regs[1] = l, _u64("sid")
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=True)])


def _inv_lcs(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        z3.ULE(st.regs[2], bv64(BLEA_CAP)),
        st.regs[4] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[5], st.regs[2]),
        z3.ULE(st.regs[6], st.regs[5]),
        st.regs[7] == bv64(BLEE_SIZE),
    )


register_spec(ProofSpec(
    name="mako_blease_confirm_sub",
    setup=_setup_lcs,
    postcond=lambda entry, ret: z3.ULE(ret.regs[0], bv64(BLEA_CAP)),
    loops=[
        LoopInvariant(
            label=".Lblc_loop",
            invariant=_inv_lcs,
            variant=lambda _init, st: st.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 8, 9, 10, 11),
            havoc_mem=True,
        )
    ],
))


# 6. mako_blease_requeue_sub
def _setup_lrs(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0], st.regs[1] = l, _u64("sid")
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=True)])


def _inv_lrs(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        z3.ULE(st.regs[2], bv64(BLEA_CAP)),
        st.regs[4] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[5], st.regs[2]),
        z3.ULE(st.regs[7], st.regs[5]),
        z3.ULE(st.regs[8], st.regs[7]),
        st.regs[9] == bv64(BLEE_SIZE),
    )


register_spec(ProofSpec(
    name="mako_blease_requeue_sub",
    setup=_setup_lrs,
    postcond=lambda entry, ret: z3.BoolVal(True),
    loops=[
        LoopInvariant(
            label=".Lblr_loop",
            invariant=_inv_lrs,
            variant=lambda _init, st: st.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        )
    ],
))


# 7. mako_blease_all_confirmed_for
def _setup_lac(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0], st.regs[1] = l, _u64("ct")
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=False)])


def _inv_lac(init: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        z3.ULE(st.regs[2], bv64(BLEA_CAP)),
        st.regs[4] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[5], st.regs[2]),
        z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(1)),
        st.regs[7] == bv64(BLEE_SIZE),
    )


register_spec(ProofSpec(
    name="mako_blease_all_confirmed_for",
    setup=_setup_lac,
    postcond=lambda entry, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
    loops=[
        LoopInvariant(
            label=".Lbla_loop",
            invariant=_inv_lac,
            variant=lambda _init, st: st.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 8, 9, 10),
        )
    ],
))


# 8. mako_blease_prune_channel
def _setup_lpr(st: SymState) -> None:
    l = bv64(0x100000)
    st.regs[0], st.regs[1] = l, _u64("ct")
    st.regions.extend([MemRegion("l", l, bv64(BLEA_SIZE), writable=True)])


def _inv_lpr(init: SymState, st: SymState) -> z3.BoolRef:
    c0 = _min_u(init.mem.load(init.regs[0] + bv64(BLEA_COUNT), 8), bv64(BLEA_CAP))
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        st.regs[2] == c0,
        st.regs[4] == init.regs[0] + bv64(BLEA_ENTRIES),
        z3.ULE(st.regs[5], st.regs[2]),
        z3.ULE(st.regs[6], st.regs[5]),
        z3.ULE(st.regs[7], st.regs[6]),
        z3.ULE(st.regs[8], st.regs[6]),
        z3.ULE(st.regs[9], st.regs[6]),
        st.regs[10] == bv64(BLEE_SIZE),
    )


register_spec(ProofSpec(
    name="mako_blease_prune_channel",
    setup=_setup_lpr,
    postcond=lambda entry, ret: z3.And(
        z3.ULE(ret.mem.load(entry.regs[0] + bv64(BLEA_COUNT), 8), bv64(BLEA_CAP)),
        ret.mem.load(entry.regs[0] + bv64(BLEA_COUNT), 8) + ret.regs[0]
        == _min_u(entry.mem.load(entry.regs[0] + bv64(BLEA_COUNT), 8), bv64(BLEA_CAP)),
    ),
    loops=[
        LoopInvariant(
            label=".Lblpr_loop",
            invariant=_inv_lpr,
            variant=lambda _init, st: st.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 11, 12, 13, 14, 15),
            havoc_mem=True,
        )
    ],
))


# 9. mako_bshd_tx_da_bytes
def _setup_tda(st: SymState) -> None:
    tx, htab = bv64(0x100000), bv64(0x200000)
    tlen = _u64("tlen")
    st.regs[0], st.regs[1], st.regs[2] = tx, tlen, htab
    st.regions.extend([
        MemRegion("tx", tx, tlen, writable=False),
        MemRegion("htab", htab, bv64(8192 * 4), writable=True),
    ])


def _ch_tda(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"tda_{st.steps}"
    if callee == "mako_l1fee_is_exempt":
        _chk(st, st.regs[0], st.regs[1], False, obs, tag, "tx")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"ex_{st.steps}", 64)
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return True
    if callee == "mako_flz_compress_len":
        _chk(st, st.regs[0], st.regs[1], False, obs, tag + "_t", "tx")
        _chk(st, st.regs[2], bv64(8192 * 4), True, obs, tag + "_h", "htab")
        _havoc(st, 48)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"flz_{st.steps}", 64)
        return True
    if callee == "mako_l1fee_fjord_est_size":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"fjs_{st.steps}", 64)
        return True
    return False


register_spec(ProofSpec(
    name="mako_bshd_tx_da_bytes",
    setup=_setup_tda,
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 20)),
    postcond=lambda entry, ret: z3.BoolVal(True),
    call_handler=_ch_tda,
))


# 10. mako_bshd_init
def _setup_si(st: SymState) -> None:
    st.regs[0], st.regs[1], st.regs[2] = _u64("e"), _u64("tout"), _u64("ir")
    st.regions.extend([MemRegion("e", bv64(0x100000), bv64(BSHD_SIZE), writable=True)])


def _post_si(entry: SymState, ret: SymState) -> z3.BoolRef:
    e = entry.regs[0]
    r = ret.mem.load(e + bv64(BSHD_RATIO_Q15), 8)
    return z3.If(
        z3.And(e != bv64(0), entry.regs[1] != bv64(0)),
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            z3.UGE(r, bv64(BSHD_RATIO_MIN)),
            z3.ULE(r, bv64(BSHD_RATIO_MAX)),
            ret.mem.load(e + bv64(BSHD_TARGET_OUT), 8) == entry.regs[1],
            ret.mem.load(e + bv64(BSHD_BLOCKS), 8) == bv64(0),
        ),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_bshd_init",
    setup=_setup_si,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
    postcond=_post_si,
))


# 11. mako_bshd_add_block
def _setup_sab(st: SymState) -> None:
    e = bv64(0x100000)
    st.regs[0], st.regs[1], st.regs[2] = e, _u64("raw"), _u64("uda")
    st.regions.extend([MemRegion("e", e, bv64(BSHD_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_bshd_add_block",
    setup=_setup_sab,
    postcond=lambda entry, ret: z3.And(
        z3.UGE(ret.regs[0], ret.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_EST_DA), 8)),
        z3.UGE(
            ret.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_EST_DA), 8),
            entry.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_EST_DA), 8),
        ),
        ret.mem.load(entry.regs[0] + bv64(BSHD_BLOCKS), 8)
        == _sat_inc(entry.mem.load(entry.regs[0] + bv64(BSHD_BLOCKS), 8)),
    ),
))


# 12. mako_bshd_should_close
def _setup_ssc(st: SymState) -> None:
    e = bv64(0x100000)
    st.regs[0] = e
    st.regions.extend([MemRegion("e", e, bv64(BSHD_SIZE), writable=False)])


register_spec(ProofSpec(
    name="mako_bshd_should_close",
    setup=_setup_ssc,
    postcond=lambda entry, ret: z3.And(
        z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
        z3.Implies(
            entry.mem.load(entry.regs[0] + bv64(BSHD_BLOCKS), 8) == bv64(0),
            ret.regs[0] == bv64(0),
        ),
        z3.Implies(
            z3.And(
                entry.mem.load(entry.regs[0] + bv64(BSHD_BLOCKS), 8) != bv64(0),
                z3.UGE(
                    entry.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_EST_DA), 8),
                    entry.mem.load(entry.regs[0] + bv64(BSHD_TARGET_OUT), 8),
                ),
            ),
            ret.regs[0] == bv64(1),
        ),
    ),
))


# 13. mako_bshd_record_actual
def _setup_sra(st: SymState) -> None:
    e = bv64(0x100000)
    st.regs[0], st.regs[1], st.regs[2] = e, _u64("araw"), _u64("acomp")
    st.regions.extend([MemRegion("e", e, bv64(BSHD_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_bshd_record_actual",
    setup=_setup_sra,
    postcond=lambda entry, ret: z3.And(
        z3.UGE(ret.regs[0], bv64(BSHD_RATIO_MIN)),
        z3.ULE(ret.regs[0], bv64(BSHD_RATIO_MAX)),
        ret.mem.load(entry.regs[0] + bv64(BSHD_RATIO_Q15), 8) == ret.regs[0],
        ret.mem.load(entry.regs[0] + bv64(BSHD_BLOCKS), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_RAW), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BSHD_ACCUM_EST_DA), 8) == bv64(0),
        ret.mem.load(entry.regs[0] + bv64(BSHD_SAMPLES), 8)
        == _sat_inc(entry.mem.load(entry.regs[0] + bv64(BSHD_SAMPLES), 8)),
    ),
))
