"""Formal Z3 specifications for pure-ASM batcher L2/L1 sources & derivation poller.

Covers all 21 functions in src/batcher/source/source.S:
  - Structural helpers (7): hash32_eq, copy32, copy48, blk_is_zero, blk_eq,
    snap_lacks_heads, snap_eq
  - PollingBlockSource (6): l2_init, l2_poll_delay, l2_expected_num,
    l2_reset_catchup, l2_on_error, l2_on_block
  - HybridL1HeadSource (5): l1_init, l1_on_head, l1_on_sub_eof,
    l1_on_poll_err, l1_poll_due
  - DerivationStatusPoller (3): ds_init, ds_on_error, ds_on_poll
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0

BSRC_BLK_SIZE = 48
BSRC_PB_SIZE = 80

BSRC_L2_TIP_NUM = 32
BSRC_L2_POLL_INT = 48
BSRC_L2_NEXT_POLL = 56
BSRC_L2_BLOCKS = 64
BSRC_L2_REORGS = 72
BSRC_L2_ERRORS = 80
BSRC_L2_UNEXP = 88
BSRC_L2_RESETS = 96
BSRC_L2_SIZE = 104

BSRC_EVT_BLOCK = 1
BSRC_EVT_REORG = 2
BSRC_EVT_UNEXPECTED_NUM = 3
BSRC_EVT_RETRY = 4

BSRC_L1_HAS_HEAD = 0
BSRC_L1_LAST_HEAD = 8
BSRC_L1_SUB_ACTIVE = 16
BSRC_L1_POLL_INT = 24
BSRC_L1_NEXT_POLL = 32
BSRC_L1_EMITTED = 40
BSRC_L1_SKIPPED = 48
BSRC_L1_POLL_ERRS = 56
BSRC_L1_SUB_DROPS = 64
BSRC_L1_SIZE = 72

BSRC_SNAP_SIZE = 96

BSRC_DS_POLL_INT = 96
BSRC_DS_NEXT_POLL = 104
BSRC_DS_ERRORS = 136
BSRC_DS_SIZE = 144

BSRC_DS_SKIP_DUP = 0
BSRC_DS_EMIT = 1
BSRC_DS_SKIP_EMPTY = 2

U64_MAX = z3.BitVecVal((1 << 64) - 1, 64)


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), U64_MAX, s)


def _sat_sub(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _load64(mem: SymMem, base: z3.BitVecRef, off: int) -> z3.BitVecRef:
    return mem.load(base + bv64(off), 8)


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
        z3.Array(f"bsrc_mem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _add_reg(st: SymState, idx: int, name: str, base: int, size: int, writable: bool) -> None:
    b = bv64(base)
    st.regs[idx] = b
    st.regions.append(MemRegion(name, b, bv64(size), writable=writable))


def _bsrc_call_handler(
    st: SymState,
    callee: str,
    obs: List[Tuple[str, z3.BoolRef]],
    *,
    frame: int = 32,
    src_reg: str = "src",
    pb_reg: str = "pb",
) -> bool:
    tag = f"{callee}_{st.steps}"
    if callee == "mako_bsrc_blk_is_zero":
        _chk(st, st.regs[0], bv64(BSRC_BLK_SIZE), False, obs, tag, src_reg)
        v = z3.BitVec(f"biz_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        return True
    if callee == "mako_bsrc_blk_eq":
        _chk(st, st.regs[0], bv64(BSRC_BLK_SIZE), False, obs, f"{tag}_a", src_reg)
        _chk(st, st.regs[1], bv64(BSRC_BLK_SIZE), False, obs, f"{tag}_b", pb_reg)
        v = z3.BitVec(f"beq_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        return True
    if callee == "mako_bsrc_hash32_eq":
        _chk(st, st.regs[0], bv64(32), False, obs, f"{tag}_a", pb_reg)
        _chk(st, st.regs[1], bv64(32), False, obs, f"{tag}_b", src_reg)
        v = z3.BitVec(f"heq_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        return True
    if callee == "mako_bsrc_copy32":
        _chk(st, st.regs[0], bv64(32), True, obs, f"{tag}_d", src_reg)
        _chk(st, st.regs[1], bv64(32), False, obs, f"{tag}_s", pb_reg)
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_bsrc_copy48":
        _chk(st, st.regs[0], bv64(BSRC_BLK_SIZE), True, obs, f"{tag}_d", src_reg)
        _chk(st, st.regs[1], bv64(BSRC_BLK_SIZE), False, obs, f"{tag}_s", pb_reg)
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_bsrc_snap_lacks_heads":
        _chk(st, st.regs[0], bv64(BSRC_SNAP_SIZE), False, obs, tag, pb_reg)
        v = z3.BitVec(f"slh_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        return True
    if callee == "mako_bsrc_snap_eq":
        _chk(st, st.regs[0], bv64(BSRC_SNAP_SIZE), False, obs, f"{tag}_a", src_reg)
        _chk(st, st.regs[1], bv64(BSRC_SNAP_SIZE), False, obs, f"{tag}_b", pb_reg)
        v = z3.BitVec(f"seq_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        return True
    if callee == "mako_bsrc_l2_expected_num":
        _chk(st, st.regs[0], bv64(BSRC_L2_SIZE), False, obs, tag, src_reg)
        v = z3.BitVec(f"exp_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        return True
    if callee == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag)
        v = z3.BitVec(f"ld64_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, src_reg)
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        return True
    return False


# ---------------------------------------------------------------------------
# 1. Structural helpers (7)
# ---------------------------------------------------------------------------


def _setup_pair(size: int, dst_w: bool = False):
    def _s(st: SymState) -> None:
        _add_reg(st, 0, "a", 0x2000_0000, size, dst_w)
        _add_reg(st, 1, "b", 0x3000_0000, size, False)

    return _s


def _spec_hash32_eq() -> ProofSpec:
    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        a, b = init.regs[0], init.regs[1]
        eq_all = z3.And(
            *[_load64(init.mem, a, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24)]
        )
        return ret.regs[0] == z3.If(eq_all, bv64(1), bv64(0))

    return ProofSpec(name="mako_bsrc_hash32_eq", setup=_setup_pair(32), postcond=post)


def _spec_copy32() -> ProofSpec:
    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        a, b = init.regs[0], init.regs[1]
        return z3.And(
            *[_load64(ret.mem, a, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24)]
        )

    return ProofSpec(name="mako_bsrc_copy32", setup=_setup_pair(32, dst_w=True), postcond=post)


def _spec_copy48() -> ProofSpec:
    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        a, b = init.regs[0], init.regs[1]
        return z3.And(
            *[_load64(ret.mem, a, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24, 32, 40)]
        )

    return ProofSpec(
        name="mako_bsrc_copy48", setup=_setup_pair(BSRC_BLK_SIZE, dst_w=True), postcond=post
    )


def _spec_blk_is_zero() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "blk", 0x2000_0000, BSRC_BLK_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        p = init.regs[0]
        all_z = z3.And(*[_load64(init.mem, p, o) == bv64(0) for o in (0, 8, 16, 24, 32, 40)])
        return ret.regs[0] == z3.If(all_z, bv64(1), bv64(0))

    return ProofSpec(name="mako_bsrc_blk_is_zero", setup=setup, postcond=post)


def _spec_blk_eq() -> ProofSpec:
    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        a, b = init.regs[0], init.regs[1]
        eq_all = z3.And(
            *[_load64(init.mem, a, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24, 32, 40)]
        )
        return ret.regs[0] == z3.If(eq_all, bv64(1), bv64(0))

    return ProofSpec(name="mako_bsrc_blk_eq", setup=_setup_pair(BSRC_BLK_SIZE), postcond=post)


def _spec_snap_lacks_heads() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "snap", 0x2000_0000, BSRC_SNAP_SIZE, False)

    return ProofSpec(
        name="mako_bsrc_snap_lacks_heads",
        setup=setup,
        postcond=lambda _i, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=lambda st, c, o: _bsrc_call_handler(
            st, c, o, frame=32, src_reg="snap", pb_reg=""
        ),
    )


def _spec_snap_eq() -> ProofSpec:
    return ProofSpec(
        name="mako_bsrc_snap_eq",
        setup=_setup_pair(BSRC_SNAP_SIZE),
        postcond=lambda _i, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=lambda st, c, o: _bsrc_call_handler(
            st, c, o, frame=32, src_reg="a", pb_reg="b"
        ),
    )


# ---------------------------------------------------------------------------
# 2. PollingBlockSource (6)
# ---------------------------------------------------------------------------


def _spec_l2_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, True)
        _add_reg(st, 1, "blk", 0x3000_0000, BSRC_BLK_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s, b = init.regs[0], init.regs[1]
        copied = z3.And(
            *[_load64(ret.mem, s, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24, 32, 40)]
        )
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            copied,
            _load64(ret.mem, s, BSRC_L2_POLL_INT) == init.regs[2],
            _load64(ret.mem, s, BSRC_L2_NEXT_POLL) == init.regs[3],
            _load64(ret.mem, s, BSRC_L2_BLOCKS) == bv64(0),
            _load64(ret.mem, s, BSRC_L2_REORGS) == bv64(0),
            _load64(ret.mem, s, BSRC_L2_ERRORS) == bv64(0),
            _load64(ret.mem, s, BSRC_L2_UNEXP) == bv64(0),
            _load64(ret.mem, s, BSRC_L2_RESETS) == bv64(0),
        )

    return ProofSpec(name="mako_bsrc_l2_init", setup=setup, postcond=post)


def _spec_l2_poll_delay() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        nxt = _load64(init.mem, init.regs[0], BSRC_L2_NEXT_POLL)
        return ret.regs[0] == _sat_sub(nxt, init.regs[1])

    return ProofSpec(name="mako_bsrc_l2_poll_delay", setup=setup, postcond=post)


def _spec_l2_expected_num() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        tip = _load64(init.mem, init.regs[0], BSRC_L2_TIP_NUM)
        return ret.regs[0] == _sat_add(tip, bv64(1))

    return ProofSpec(name="mako_bsrc_l2_expected_num", setup=setup, postcond=post)


def _spec_l2_reset_catchup() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, True)
        _add_reg(st, 1, "blk", 0x3000_0000, BSRC_BLK_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s, b = init.regs[0], init.regs[1]
        copied = z3.And(
            *[_load64(ret.mem, s, o) == _load64(init.mem, b, o) for o in (0, 8, 16, 24, 32, 40)]
        )
        pint = _load64(init.mem, s, BSRC_L2_POLL_INT)
        old_res = _load64(init.mem, s, BSRC_L2_RESETS)
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            copied,
            _load64(ret.mem, s, BSRC_L2_NEXT_POLL) == _sat_add(init.regs[2], pint),
            _load64(ret.mem, s, BSRC_L2_RESETS) == _sat_add(old_res, bv64(1)),
        )

    return ProofSpec(name="mako_bsrc_l2_reset_catchup", setup=setup, postcond=post)


def _spec_l2_on_error() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        pint = _load64(init.mem, s, BSRC_L2_POLL_INT)
        old_e = _load64(init.mem, s, BSRC_L2_ERRORS)
        exp_e = z3.If(init.regs[1] != bv64(0), _sat_add(old_e, bv64(1)), old_e)
        return z3.And(
            ret.regs[0] == bv64(BSRC_EVT_RETRY),
            _load64(ret.mem, s, BSRC_L2_NEXT_POLL) == _sat_add(init.regs[2], pint),
            _load64(ret.mem, s, BSRC_L2_ERRORS) == exp_e,
        )

    return ProofSpec(name="mako_bsrc_l2_on_error", setup=setup, postcond=post)


def _spec_l2_on_block() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L2_SIZE, True)
        _add_reg(st, 1, "pb", 0x3000_0000, BSRC_PB_SIZE, False)

    return ProofSpec(
        name="mako_bsrc_l2_on_block",
        setup=setup,
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(BSRC_EVT_BLOCK),
            r.regs[0] == bv64(BSRC_EVT_REORG),
            r.regs[0] == bv64(BSRC_EVT_UNEXPECTED_NUM),
        ),
        call_handler=lambda st, c, o: _bsrc_call_handler(
            st, c, o, frame=64, src_reg="src", pb_reg="pb"
        ),
    )


# ---------------------------------------------------------------------------
# 3. HybridL1HeadSource (5)
# ---------------------------------------------------------------------------


def _spec_l1_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L1_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        exp_sub = z3.If(init.regs[1] != bv64(0), bv64(1), bv64(0))
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, s, BSRC_L1_HAS_HEAD) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_LAST_HEAD) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_SUB_ACTIVE) == exp_sub,
            _load64(ret.mem, s, BSRC_L1_POLL_INT) == init.regs[2],
            _load64(ret.mem, s, BSRC_L1_NEXT_POLL) == _sat_add(init.regs[3], init.regs[2]),
            _load64(ret.mem, s, BSRC_L1_EMITTED) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_SKIPPED) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_POLL_ERRS) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_SUB_DROPS) == bv64(0),
        )

    return ProofSpec(name="mako_bsrc_l1_init", setup=setup, postcond=post)


def _spec_l1_on_head() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L1_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        head, from_poll, now = init.regs[1], init.regs[2], init.regs[3]
        has_h = _load64(init.mem, s, BSRC_L1_HAS_HEAD)
        last_h = _load64(init.mem, s, BSRC_L1_LAST_HEAD)
        pint = _load64(init.mem, s, BSRC_L1_POLL_INT)
        old_np = _load64(init.mem, s, BSRC_L1_NEXT_POLL)
        old_em = _load64(init.mem, s, BSRC_L1_EMITTED)
        old_sk = _load64(init.mem, s, BSRC_L1_SKIPPED)
        stale = z3.And(has_h != bv64(0), z3.UGE(last_h, head))
        exp_np = z3.If(from_poll != bv64(0), _sat_add(now, pint), old_np)
        return z3.And(
            _load64(ret.mem, s, BSRC_L1_NEXT_POLL) == exp_np,
            z3.If(
                stale,
                z3.And(
                    ret.regs[0] == bv64(0),
                    _load64(ret.mem, s, BSRC_L1_HAS_HEAD) == has_h,
                    _load64(ret.mem, s, BSRC_L1_LAST_HEAD) == last_h,
                    _load64(ret.mem, s, BSRC_L1_SKIPPED) == _sat_add(old_sk, bv64(1)),
                    _load64(ret.mem, s, BSRC_L1_EMITTED) == old_em,
                ),
                z3.And(
                    ret.regs[0] == bv64(1),
                    _load64(ret.mem, s, BSRC_L1_HAS_HEAD) == bv64(1),
                    _load64(ret.mem, s, BSRC_L1_LAST_HEAD) == head,
                    _load64(ret.mem, s, BSRC_L1_EMITTED) == _sat_add(old_em, bv64(1)),
                    _load64(ret.mem, s, BSRC_L1_SKIPPED) == old_sk,
                ),
            ),
        )

    return ProofSpec(name="mako_bsrc_l1_on_head", setup=setup, postcond=post)


def _spec_l1_on_sub_eof() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L1_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        old_act = _load64(init.mem, s, BSRC_L1_SUB_ACTIVE)
        old_drp = _load64(init.mem, s, BSRC_L1_SUB_DROPS)
        exp_drp = z3.If(old_act != bv64(0), _sat_add(old_drp, bv64(1)), old_drp)
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, s, BSRC_L1_SUB_ACTIVE) == bv64(0),
            _load64(ret.mem, s, BSRC_L1_SUB_DROPS) == exp_drp,
        )

    return ProofSpec(name="mako_bsrc_l1_on_sub_eof", setup=setup, postcond=post)


def _spec_l1_on_poll_err() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L1_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        pint = _load64(init.mem, s, BSRC_L1_POLL_INT)
        old_e = _load64(init.mem, s, BSRC_L1_POLL_ERRS)
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, s, BSRC_L1_NEXT_POLL) == _sat_add(init.regs[1], pint),
            _load64(ret.mem, s, BSRC_L1_POLL_ERRS) == _sat_add(old_e, bv64(1)),
        )

    return ProofSpec(name="mako_bsrc_l1_on_poll_err", setup=setup, postcond=post)


def _spec_l1_poll_due() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "src", 0x2000_0000, BSRC_L1_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        nxt = _load64(init.mem, init.regs[0], BSRC_L1_NEXT_POLL)
        return ret.regs[0] == z3.If(z3.UGE(init.regs[1], nxt), bv64(1), bv64(0))

    return ProofSpec(name="mako_bsrc_l1_poll_due", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 4. DerivationStatusPoller (3)
# ---------------------------------------------------------------------------


def _spec_ds_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "pol", 0x2000_0000, BSRC_DS_SIZE, True)
        _add_reg(st, 1, "snap", 0x3000_0000, BSRC_SNAP_SIZE, False)

    return ProofSpec(
        name="mako_bsrc_ds_init",
        setup=setup,
        postcond=lambda _i, r: r.regs[0] == bv64(MAKO_OK),
        call_handler=lambda st, c, o: _bsrc_call_handler(
            st, c, o, frame=48, src_reg="pol", pb_reg="snap"
        ),
    )


def _spec_ds_on_error() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "pol", 0x2000_0000, BSRC_DS_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        p = init.regs[0]
        pint = _load64(init.mem, p, BSRC_DS_POLL_INT)
        old_e = _load64(init.mem, p, BSRC_DS_ERRORS)
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, p, BSRC_DS_NEXT_POLL) == _sat_add(init.regs[1], pint),
            _load64(ret.mem, p, BSRC_DS_ERRORS) == _sat_add(old_e, bv64(1)),
        )

    return ProofSpec(name="mako_bsrc_ds_on_error", setup=setup, postcond=post)


def _spec_ds_on_poll() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "pol", 0x2000_0000, BSRC_DS_SIZE, True)
        _add_reg(st, 1, "snap", 0x3000_0000, BSRC_SNAP_SIZE, False)

    return ProofSpec(
        name="mako_bsrc_ds_on_poll",
        setup=setup,
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(BSRC_DS_SKIP_DUP),
            r.regs[0] == bv64(BSRC_DS_EMIT),
            r.regs[0] == bv64(BSRC_DS_SKIP_EMPTY),
        ),
        call_handler=lambda st, c, o: _bsrc_call_handler(
            st, c, o, frame=48, src_reg="pol", pb_reg="snap"
        ),
    )


for _spec in [
    _spec_hash32_eq(),
    _spec_copy32(),
    _spec_copy48(),
    _spec_blk_is_zero(),
    _spec_blk_eq(),
    _spec_snap_lacks_heads(),
    _spec_snap_eq(),
    _spec_l2_init(),
    _spec_l2_poll_delay(),
    _spec_l2_expected_num(),
    _spec_l2_reset_catchup(),
    _spec_l2_on_error(),
    _spec_l2_on_block(),
    _spec_l1_init(),
    _spec_l1_on_head(),
    _spec_l1_on_sub_eof(),
    _spec_l1_on_poll_err(),
    _spec_l1_poll_due(),
    _spec_ds_init(),
    _spec_ds_on_error(),
    _spec_ds_on_poll(),
]:
    register_spec(_spec)
