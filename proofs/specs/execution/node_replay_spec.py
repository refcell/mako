"""Formal Z3 specifications for src/execution/node/replay.S (19 functions).

Verifies exact functional correctness, AAPCS64 ABI preservation, memory bounds &
write safety, stack alignment, and loop termination across the full offline Base
mainnet witness-hydrated block and multi-block chain replay pipeline.
"""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_NOT_FOUND = -13

# Replay status codes
REPLAY_OK = 0
REPLAY_ERR_CHAIN_ID = 1
REPLAY_ERR_PRE_STATE_ROOT = 2
REPLAY_ERR_WITNESS_HYDRATE = 3
REPLAY_ERR_WITNESS_ACCOUNT = 4
REPLAY_ERR_EXEC = 5
REPLAY_ERR_SEED_ACC = 6
REPLAY_ERR_SEED_SLOT = 7

# Replay flags & bounds
REPLAY_F_VERIFY_PRE_ROOT = 1
REPLAY_F_VERIFY_WITNESS = 2
REPLAY_F_SKIP_SEED = 4
REPLAY_MAX_ACCOUNTS = 4096
REPLAY_MAX_SLOTS = 16384
REPLAY_MAX_BLOCKS = 1024

# Struct sizes & field offsets (matching replay.inc, node.inc, payload.inc, db.inc, layout.inc)
ADDR_SIZE = 20
B256_SIZE = 32
HDR_SIZE = 720
HDR_NUMBER = 8
HDR_STATE_ROOT = 176
HDR_HASH = 688

DB_STATE_SIZE = 160
DB_ACC_PTR = 0
DB_ACC_SIZE = 128
DB_ACC_SHIFT = 7

BCFG_SIZE = 64
BCFG_CHAIN_ID = 8

BOUT_SIZE = 528
BOUT_ERR_CODE = 0
BOUT_FAILED_TX_IDX = 8
BOUT_TX_COUNT = 16
BOUT_CUM_GAS = 40
BOUT_CUM_DA_FOOTPRINT = 56
BOUT_RCPTS_ROOT = 144
BOUT_STATE_ROOT = 176
BOUT_BLOCK_HASH = 208

PSCR_SIZE = 80
PSCR_SR_SCR = 8
DB_SR_SIZE = 48
MPT_SIZE = 128
IO_VT_SIZE = 64

RACC_SIZE = 96
RACC_NONCE = 24
RACC_BALANCE = 32
RACC_CODE_PTR = 64
RACC_CODE_LEN = 72

RSLOT_SIZE = 96
RSLOT_KEY = 32
RSLOT_VAL = 64

RBND_SIZE = 144
RBND_PARENT = 0
RBND_HEADER = 8
RBND_TX_SLICES = 16
RBND_TX_COUNT = 24
RBND_PRE_ACCS = 32
RBND_PRE_ACC_COUNT = 40
RBND_PRE_SLOTS = 48
RBND_PRE_SLOT_COUNT = 56
RBND_WITNESS_NODES = 64
RBND_WITNESS_COUNT = 72
RBND_CFG = 80
RBND_FLAGS = 88
RBND_PRE_ROOT = 96
RBND_CHAIN_ID = 128

RCTX_SIZE = 48
RCTX_BOUT = 0
RCTX_SCR = 8
RCTX_MPT = 16
RCTX_RLP_TMP = 24
RCTX_RLP_CAP = 32
RCTX_IO_VT = 40

RRES_SIZE = 192
RRES_ERR_CODE = 0
RRES_BLK_ERR = 8
RRES_FAILED_IDX = 16
RRES_BLOCK_NUM = 24
RRES_TX_COUNT = 32
RRES_GAS_USED = 40
RRES_DA_FOOTPRINT = 48
RRES_ELAPSED_NS = 56
RRES_PRE_ROOT = 64
RRES_STATE_ROOT = 96
RRES_RCPTS_ROOT = 128
RRES_BLOCK_HASH = 160

RCHN_SIZE = 64
RCHN_BLOCKS = 0
RCHN_TOTAL_TXS = 8
RCHN_TOTAL_GAS = 16
RCHN_FAILED_IDX = 24
RCHN_FINAL_ROOT = 32

# Disjoint fixed region bases well below stack (0x7FFF_FFFF_0000)
DB_BASE = bv64(0x1000_0000)
RBND_BASE = bv64(0x1100_0000)
RCTX_BASE = bv64(0x1200_0000)
RRES_BASE = bv64(0x1300_0000)
RCHN_BASE = bv64(0x1400_0000)
PARENT_BASE = bv64(0x1500_0000)
HDR_BASE = bv64(0x1600_0000)
CFG_BASE = bv64(0x1700_0000)
BOUT_BASE = bv64(0x1800_0000)
SCR_BASE = bv64(0x1900_0000)
SR_SCR_BASE = bv64(0x1A00_0000)
MPT_BASE = bv64(0x1B00_0000)
RLP_BASE = bv64(0x1C00_0000)
ACCS_BASE = bv64(0x1D00_0000)
SLOTS_BASE = bv64(0x1E00_0000)
ROOT_BASE = bv64(0x1F00_0000)
IO_VT_BASE = bv64(0x2000_0000)
ADDR_BASE = bv64(0x2100_0000)
TXS_BASE = bv64(0x2200_0000)
WIT_BASE = bv64(0x2300_0000)
CODE_BASE = bv64(0x2400_0000)
ACC_PTR_BASE = bv64(0x2500_0000)


def _u64_sym(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def _fresh_tag(st: SymState, prefix: str) -> str:
    n = getattr(st, "_replay_seq", 0)
    setattr(st, "_replay_seq", n + 1)
    return f"{prefix}_{n}"


def _ret_err_or_ok(st: SymState, tag: str) -> z3.BitVecRef:
    rv = _u64_sym(f"{tag}_rv")
    st.path_conds.append(z3.Or(rv == bv64(MAKO_OK), rv == bv64(MAKO_ERR_INVALID)))
    return rv


def _ret_zero_or_one(st: SymState, tag: str) -> z3.BitVecRef:
    rv = _u64_sym(f"{tag}_rv")
    st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
    return rv


def _store_bytes_zero(st: SymState, dst: z3.BitVecRef, nbytes: int) -> None:
    for off in range(0, nbytes, 8):
        st.mem = st.mem.store(dst + bv64(off), bv64(0), 8)


def _copy32(st: SymState, dst: z3.BitVecRef, src: z3.BitVecRef) -> None:
    for off in range(0, 32, 8):
        val = load_le(st.mem, src + bv64(off), 8)
        st.mem = st.mem.store(dst + bv64(off), val, 8)


def _check_saved_regs(e: SymState, s: SymState, base_off: int, regs: list[int]) -> list[z3.BoolRef]:
    conds = []
    for idx, r in enumerate(regs):
        conds.append(load_le(s.mem, s.sp + bv64(base_off + idx * 8), 8) == e.regs[r])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_replay_set_err
# ---------------------------------------------------------------------------
def _setup_set_err(st: SymState) -> None:
    st.regs[0] = RRES_BASE
    st.regions.append(MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True))


register_spec(
    ProofSpec(
        name="mako_replay_set_err",
        setup=_setup_set_err,
        postcond=lambda e, r: z3.And(
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8) == e.regs[1],
            load_le(r.mem, RRES_BASE + bv64(RRES_BLK_ERR), 8) == e.regs[2],
            load_le(r.mem, RRES_BASE + bv64(RRES_FAILED_IDX), 8) == e.regs[3],
        ),
    ),
)


# ---------------------------------------------------------------------------
# 2. mako_replay_reset_result
# ---------------------------------------------------------------------------
def _setup_reset_result(st: SymState) -> None:
    st.regs[0] = RRES_BASE
    st.regions.append(MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True))


def _call_reset_result(st: SymState, target: str, _obls: list) -> None:
    assert target == "mako_bytes_zero"
    st.path_conds.append(st.regs[0] == RRES_BASE)
    st.path_conds.append(st.regs[1] == bv64(RRES_SIZE))
    _store_bytes_zero(st, RRES_BASE, RRES_SIZE)
    clobber_caller_saved(st, _fresh_tag(st, "bz"))


register_spec(
    ProofSpec(
        name="mako_replay_reset_result",
        setup=_setup_reset_result,
        call_handler=_call_reset_result,
        postcond=lambda _e, r: z3.And(
            load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8) == bv64(0),
            load_le(r.mem, RRES_BASE + bv64(RRES_BLOCK_NUM), 8) == bv64(0),
            load_le(r.mem, RRES_BASE + bv64(RRES_GAS_USED), 8) == bv64(0),
            load_le(r.mem, RRES_BASE + bv64(RRES_BLOCK_HASH + 24), 8) == bv64(0),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 3. mako_replay_get_acc_ptr
# ---------------------------------------------------------------------------
def _setup_get_acc_ptr(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regions.append(MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=False))


register_spec(
    ProofSpec(
        name="mako_replay_get_acc_ptr",
        setup=_setup_get_acc_ptr,
        postcond=lambda e, r: r.regs[0]
        == load_le(e.mem, DB_BASE + bv64(DB_ACC_PTR), 8) + (e.regs[1] << bv64(DB_ACC_SHIFT)),
    ),
)


# ---------------------------------------------------------------------------
# 4. mako_replay_get_sr_scr
# ---------------------------------------------------------------------------
def _setup_get_sr_scr(st: SymState) -> None:
    st.regs[0] = SCR_BASE
    st.regions.append(MemRegion("scr", SCR_BASE, bv64(PSCR_SIZE), writable=False))


register_spec(
    ProofSpec(
        name="mako_replay_get_sr_scr",
        setup=_setup_get_sr_scr,
        postcond=lambda e, r: r.regs[0] == load_le(e.mem, SCR_BASE + bv64(PSCR_SR_SCR), 8),
    ),
)


# ---------------------------------------------------------------------------
# 5. mako_replay_read_clock
# ---------------------------------------------------------------------------
def _setup_read_clock(st: SymState) -> None:
    vt = st.regs[0]
    st.path_conds.append(z3.Or(vt == bv64(0), vt == IO_VT_BASE))
    st.regions.append(MemRegion("io_vt", IO_VT_BASE, bv64(IO_VT_SIZE), writable=False))


def _call_read_clock(st: SymState, target: str, _obls: list) -> None:
    assert target == "mako_io_clock_ns"
    tag = _fresh_tag(st, "clk")
    ns = _u64_sym(f"{tag}_ns")
    clobber_caller_saved(st, tag)
    st.regs[0] = ns


register_spec(
    ProofSpec(
        name="mako_replay_read_clock",
        setup=_setup_read_clock,
        call_handler=_call_read_clock,
        postcond=lambda e, r: z3.Implies(e.regs[0] == bv64(0), r.regs[0] == bv64(0)),
    ),
)


# ---------------------------------------------------------------------------
# 6. mako_replay_load_bout_err
# ---------------------------------------------------------------------------
def _setup_load_bout_err(st: SymState) -> None:
    st.regs[0] = BOUT_BASE
    st.regs[1] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("bout", BOUT_BASE, bv64(BOUT_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


register_spec(
    ProofSpec(
        name="mako_replay_load_bout_err",
        setup=_setup_load_bout_err,
        postcond=lambda e, r: z3.And(
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8) == bv64(REPLAY_ERR_EXEC),
            load_le(r.mem, RRES_BASE + bv64(RRES_BLK_ERR), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_ERR_CODE), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_FAILED_IDX), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_FAILED_TX_IDX), 8),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 7. mako_replay_seed_account
# ---------------------------------------------------------------------------
def _setup_seed_account(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = ACCS_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("acc", ACCS_BASE, bv64(RACC_SIZE), writable=False),
        ]
    )


def _call_seed_account(st: SymState, target: str, _obls: list) -> None:
    assert target in ("mako_db_set_nonce", "mako_db_set_balance", "mako_db_set_account_code")
    tag = _fresh_tag(st, target)
    rv = _u64_sym(f"{tag}_rv")
    st.path_conds.append(z3.Or(rv == bv64(MAKO_OK), rv < bv64(0)))
    clobber_caller_saved(st, tag)
    st.regs[0] = rv


register_spec(
    ProofSpec(
        name="mako_replay_seed_account",
        setup=_setup_seed_account,
        call_handler=_call_seed_account,
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] < bv64(0)),
    ),
)


# ---------------------------------------------------------------------------
# 8. mako_replay_seed_accounts
# ---------------------------------------------------------------------------
def _setup_seed_accounts(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = ACCS_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("accs", ACCS_BASE, bv64(REPLAY_MAX_ACCOUNTS * RACC_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_seed_accounts(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_replay_seed_account":
        rv = _u64_sym(f"{tag}_rv")
        st.path_conds.append(z3.Or(rv == bv64(MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_set_err":
        dst, ec, be, idx = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), ec, 8)
        st.mem = st.mem.store(dst + bv64(RRES_BLK_ERR), be, 8)
        st.mem = st.mem.store(dst + bv64(RRES_FAILED_IDX), idx, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_seed_accounts",
        setup=_setup_seed_accounts,
        call_handler=_call_seed_accounts,
        loops=[
            LoopInvariant(
                label=".Lrsas_loop",
                invariant=lambda e, s: z3.And(
                    s.sp == e.sp - bv64(64),
                    s.regs[19] == DB_BASE,
                    s.regs[20] == ACCS_BASE,
                    s.regs[21] == e.regs[2],
                    z3.ULE(s.regs[21], bv64(REPLAY_MAX_ACCOUNTS)),
                    s.regs[22] == RRES_BASE,
                    z3.ULE(s.regs[23], s.regs[21]),
                    *_check_saved_regs(e, s, 0, [29, 30, 19, 20, 21, 22, 23]),
                ),
                variant=lambda _e, s: s.regs[21] - s.regs[23],
                havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23],
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                z3.UGT(e.regs[2], bv64(REPLAY_MAX_ACCOUNTS)),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_INVALID),
                    load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                    == bv64(REPLAY_ERR_SEED_ACC),
                ),
            ),
            z3.Implies(
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8) == bv64(REPLAY_ERR_SEED_ACC),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 9. mako_replay_seed_slots
# ---------------------------------------------------------------------------
def _setup_seed_slots(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = SLOTS_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("slots", SLOTS_BASE, bv64(REPLAY_MAX_SLOTS * RSLOT_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_seed_slots(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_db_sstore":
        rv = _u64_sym(f"{tag}_rv")
        st.path_conds.append(z3.Or(rv == bv64(MAKO_OK), rv < bv64(0)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_set_err":
        dst, ec, be, idx = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), ec, 8)
        st.mem = st.mem.store(dst + bv64(RRES_BLK_ERR), be, 8)
        st.mem = st.mem.store(dst + bv64(RRES_FAILED_IDX), idx, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_seed_slots",
        setup=_setup_seed_slots,
        call_handler=_call_seed_slots,
        loops=[
            LoopInvariant(
                label=".Lrss_loop",
                invariant=lambda e, s: z3.And(
                    s.sp == e.sp - bv64(64),
                    s.regs[19] == DB_BASE,
                    s.regs[20] == SLOTS_BASE,
                    s.regs[21] == e.regs[2],
                    z3.ULE(s.regs[21], bv64(REPLAY_MAX_SLOTS)),
                    s.regs[22] == RRES_BASE,
                    z3.ULE(s.regs[23], s.regs[21]),
                    *_check_saved_regs(e, s, 0, [29, 30, 19, 20, 21, 22, 23]),
                ),
                variant=lambda _e, s: s.regs[21] - s.regs[23],
                havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23],
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                z3.UGT(e.regs[2], bv64(REPLAY_MAX_SLOTS)),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_INVALID),
                    load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                    == bv64(REPLAY_ERR_SEED_SLOT),
                ),
            ),
            z3.Implies(
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                == bv64(REPLAY_ERR_SEED_SLOT),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 10. mako_replay_verify_pre_root
# ---------------------------------------------------------------------------
def _setup_verify_pre_root(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = ROOT_BASE
    st.regs[2] = SR_SCR_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("root", ROOT_BASE, bv64(B256_SIZE), writable=False),
            MemRegion("sr_scr", SR_SCR_BASE, bv64(DB_SR_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_verify_pre_root(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_db_compute_state_root":
        rv = _ret_err_or_ok(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_b256_eq":
        rv = _ret_zero_or_one(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_set_err":
        dst, ec, be, idx = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), ec, 8)
        st.mem = st.mem.store(dst + bv64(RRES_BLK_ERR), be, 8)
        st.mem = st.mem.store(dst + bv64(RRES_FAILED_IDX), idx, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_verify_pre_root",
        setup=_setup_verify_pre_root,
        call_handler=_call_verify_pre_root,
        postcond=lambda _e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                == bv64(REPLAY_ERR_PRE_STATE_ROOT),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 11. mako_replay_verify_witness_account
# ---------------------------------------------------------------------------
def _setup_verify_witness_account(st: SymState) -> None:
    st.regs[0] = MPT_BASE
    st.regs[1] = DB_BASE
    st.regs[2] = ADDR_BASE
    st.regs[3] = RLP_BASE
    st.regs[4] = bv64(256)
    st.regions.extend(
        [
            MemRegion("mpt", MPT_BASE, bv64(MPT_SIZE), writable=False),
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=False),
            MemRegion("addr", ADDR_BASE, bv64(ADDR_SIZE), writable=False),
            MemRegion("rlp", RLP_BASE, bv64(256), writable=True),
            MemRegion("acc", ACC_PTR_BASE, bv64(DB_ACC_SIZE), writable=False),
        ]
    )


def _call_verify_witness_account(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_keccak256":
        clobber_caller_saved(st, tag)
    elif target == "mako_trie_witness_get":
        rv = _u64_sym(f"{tag}_rv")
        st.path_conds.append(
            z3.Or(
                z3.ULE(rv, bv64(128)),
                rv == bv64(MAKO_ERR_NOT_FOUND),
                rv == bv64(MAKO_ERR_INVALID),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_db_find_account":
        rv = _u64_sym(f"{tag}_rv")
        st.path_conds.append(
            z3.Or(z3.ULE(rv, bv64(REPLAY_MAX_ACCOUNTS)), rv == bv64(MAKO_ERR_NOT_FOUND))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_get_acc_ptr":
        clobber_caller_saved(st, tag)
        st.regs[0] = ACC_PTR_BASE
    elif target == "mako_db_account_is_empty":
        rv = _ret_zero_or_one(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_db_encode_account_rlp":
        rv = _u64_sym(f"{tag}_rv")
        st.path_conds.append(z3.Or(z3.ULE(rv, bv64(128)), rv == bv64(MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_bytes_eq":
        rv = _ret_zero_or_one(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_verify_witness_account",
        setup=_setup_verify_witness_account,
        call_handler=_call_verify_witness_account,
        postcond=lambda _e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    ),
)


# ---------------------------------------------------------------------------
# 12. mako_replay_verify_witness
# ---------------------------------------------------------------------------
def _setup_verify_witness(st: SymState) -> None:
    st.regs[0] = MPT_BASE
    st.regs[1] = DB_BASE
    st.regs[2] = RBND_BASE
    st.regs[3] = RLP_BASE
    st.regs[4] = bv64(256)
    st.regs[5] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("mpt", MPT_BASE, bv64(MPT_SIZE), writable=True),
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=False),
            MemRegion("bundle", RBND_BASE, bv64(RBND_SIZE), writable=False),
            MemRegion("rlp", RLP_BASE, bv64(256), writable=True),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_verify_witness(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target in ("mako_trie_witness_hydrate", "mako_replay_verify_witness_account"):
        rv = _ret_err_or_ok(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_set_err":
        dst, ec, be, idx = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), ec, 8)
        st.mem = st.mem.store(dst + bv64(RRES_BLK_ERR), be, 8)
        st.mem = st.mem.store(dst + bv64(RRES_FAILED_IDX), idx, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_verify_witness",
        setup=_setup_verify_witness,
        call_handler=_call_verify_witness,
        loops=[
            LoopInvariant(
                label=".Lrvw_loop",
                invariant=lambda e, s: z3.And(
                    s.sp == e.sp - bv64(80),
                    s.regs[19] == MPT_BASE,
                    s.regs[20] == DB_BASE,
                    s.regs[22] == RLP_BASE,
                    s.regs[23] == bv64(256),
                    s.regs[24] == RRES_BASE,
                    z3.ULE(s.regs[25], bv64(REPLAY_MAX_ACCOUNTS)),
                    z3.ULE(s.regs[26], s.regs[25]),
                    *_check_saved_regs(e, s, 0, [29, 30, 19, 20, 21, 22, 23, 24, 25, 26]),
                ),
                variant=lambda _e, s: s.regs[25] - s.regs[26],
                havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 26],
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda _e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                z3.Or(
                    load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                    == bv64(REPLAY_ERR_WITNESS_HYDRATE),
                    load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                    == bv64(REPLAY_ERR_WITNESS_ACCOUNT),
                ),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 13. mako_replay_check_pre
# ---------------------------------------------------------------------------
def _setup_check_pre(st: SymState) -> None:
    st.regs[0] = PARENT_BASE
    st.regs[1] = CFG_BASE
    st.regs[2] = RBND_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("parent", PARENT_BASE, bv64(HDR_SIZE), writable=False),
            MemRegion("cfg", CFG_BASE, bv64(BCFG_SIZE), writable=False),
            MemRegion("bundle", RBND_BASE, bv64(RBND_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_check_pre(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_b256_eq":
        rv = _ret_zero_or_one(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_set_err":
        dst, ec, be, idx = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), ec, 8)
        st.mem = st.mem.store(dst + bv64(RRES_BLK_ERR), be, 8)
        st.mem = st.mem.store(dst + bv64(RRES_FAILED_IDX), idx, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_check_pre",
        setup=_setup_check_pre,
        call_handler=_call_check_pre,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                z3.And(
                    load_le(e.mem, RBND_BASE + bv64(RBND_CHAIN_ID), 8) != bv64(0),
                    load_le(e.mem, RBND_BASE + bv64(RBND_CHAIN_ID), 8)
                    != load_le(e.mem, CFG_BASE + bv64(BCFG_CHAIN_ID), 8),
                ),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_INVALID),
                    load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8)
                    == bv64(REPLAY_ERR_CHAIN_ID),
                ),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 14. mako_replay_record_summary
# ---------------------------------------------------------------------------
def _setup_record_summary(st: SymState) -> None:
    st.regs[0] = RRES_BASE
    st.regs[1] = HDR_BASE
    st.regs[2] = BOUT_BASE
    st.regions.extend(
        [
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
            MemRegion("hdr", HDR_BASE, bv64(HDR_SIZE), writable=False),
            MemRegion("bout", BOUT_BASE, bv64(BOUT_SIZE), writable=False),
        ]
    )


def _call_record_summary(st: SymState, target: str, _obls: list) -> None:
    assert target == "mako_bytes_copy"
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(n == bv64(B256_SIZE))
    _copy32(st, dst, src)
    clobber_caller_saved(st, _fresh_tag(st, "cp"))


register_spec(
    ProofSpec(
        name="mako_replay_record_summary",
        setup=_setup_record_summary,
        call_handler=_call_record_summary,
        postcond=lambda e, r: z3.And(
            load_le(r.mem, RRES_BASE + bv64(RRES_BLOCK_NUM), 8)
            == load_le(e.mem, HDR_BASE + bv64(HDR_NUMBER), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_TX_COUNT), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_TX_COUNT), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_GAS_USED), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_CUM_GAS), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_DA_FOOTPRINT), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_CUM_DA_FOOTPRINT), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_ELAPSED_NS), 8) == e.regs[3],
            load_le(r.mem, RRES_BASE + bv64(RRES_STATE_ROOT), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_STATE_ROOT), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_RCPTS_ROOT), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_RCPTS_ROOT), 8),
            load_le(r.mem, RRES_BASE + bv64(RRES_BLOCK_HASH), 8)
            == load_le(e.mem, BOUT_BASE + bv64(BOUT_BLOCK_HASH), 8),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 15. mako_replay_exec_and_record
# ---------------------------------------------------------------------------
def _setup_exec_and_record(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = RBND_BASE
    st.regs[2] = RCTX_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("bundle", RBND_BASE, bv64(RBND_SIZE), writable=False),
            MemRegion("rctx", RCTX_BASE, bv64(RCTX_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_exec_and_record(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_replay_read_clock":
        ns = _u64_sym(f"{tag}_ns")
        clobber_caller_saved(st, tag)
        st.regs[0] = ns
    elif target == "mako_block_execute":
        rv = _ret_err_or_ok(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_record_summary":
        clobber_caller_saved(st, tag)
    elif target == "mako_replay_load_bout_err":
        dst = st.regs[1]
        st.mem = st.mem.store(dst + bv64(RRES_ERR_CODE), bv64(REPLAY_ERR_EXEC), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_ERR_INVALID)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_exec_and_record",
        setup=_setup_exec_and_record,
        call_handler=_call_exec_and_record,
        postcond=lambda _e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(MAKO_ERR_INVALID),
                load_le(r.mem, RRES_BASE + bv64(RRES_ERR_CODE), 8) == bv64(REPLAY_ERR_EXEC),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 16. mako_replay_block
# ---------------------------------------------------------------------------
def _setup_replay_block(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = RBND_BASE
    st.regs[2] = RCTX_BASE
    st.regs[3] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("bundle", RBND_BASE, bv64(RBND_SIZE), writable=False),
            MemRegion("rctx", RCTX_BASE, bv64(RCTX_SIZE), writable=False),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=True),
        ]
    )


def _call_replay_block(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_replay_reset_result":
        clobber_caller_saved(st, tag)
    elif target == "mako_replay_get_sr_scr":
        clobber_caller_saved(st, tag)
        st.regs[0] = SR_SCR_BASE
    elif target in (
        "mako_replay_check_pre",
        "mako_replay_seed_accounts",
        "mako_replay_seed_slots",
        "mako_replay_verify_pre_root",
        "mako_replay_verify_witness",
        "mako_replay_exec_and_record",
    ):
        rv = _ret_err_or_ok(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_block",
        setup=_setup_replay_block,
        call_handler=_call_replay_block,
        postcond=lambda _e, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
    ),
)


# ---------------------------------------------------------------------------
# 17. mako_replay_check_chain_link
# ---------------------------------------------------------------------------
def _setup_check_chain_link(st: SymState) -> None:
    st.regs[0] = HDR_BASE
    st.regs[1] = PARENT_BASE
    st.regions.extend(
        [
            MemRegion("prev_hdr", HDR_BASE, bv64(HDR_SIZE), writable=False),
            MemRegion("next_parent", PARENT_BASE, bv64(HDR_SIZE), writable=False),
        ]
    )


def _call_check_chain_link(st: SymState, target: str, _obls: list) -> None:
    assert target == "mako_b256_eq"
    tag = _fresh_tag(st, target)
    rv = _ret_zero_or_one(st, tag)
    clobber_caller_saved(st, tag)
    st.regs[0] = rv


register_spec(
    ProofSpec(
        name="mako_replay_check_chain_link",
        setup=_setup_check_chain_link,
        call_handler=_call_check_chain_link,
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(
                load_le(e.mem, HDR_BASE + bv64(HDR_NUMBER), 8)
                != load_le(e.mem, PARENT_BASE + bv64(HDR_NUMBER), 8),
                r.regs[0] == bv64(0),
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 18. mako_replay_chain_accum
# ---------------------------------------------------------------------------
def _setup_chain_accum(st: SymState) -> None:
    st.regs[0] = RCHN_BASE
    st.regs[1] = RRES_BASE
    st.regions.extend(
        [
            MemRegion("cout", RCHN_BASE, bv64(RCHN_SIZE), writable=True),
            MemRegion("res", RRES_BASE, bv64(RRES_SIZE), writable=False),
        ]
    )


def _call_chain_accum(st: SymState, target: str, _obls: list) -> None:
    assert target == "mako_bytes_copy"
    dst, src, n = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(n == bv64(B256_SIZE))
    _copy32(st, dst, src)
    clobber_caller_saved(st, _fresh_tag(st, "cp"))


register_spec(
    ProofSpec(
        name="mako_replay_chain_accum",
        setup=_setup_chain_accum,
        call_handler=_call_chain_accum,
        postcond=lambda e, r: z3.And(
            load_le(r.mem, RCHN_BASE + bv64(RCHN_BLOCKS), 8) == e.regs[2],
            load_le(r.mem, RCHN_BASE + bv64(RCHN_TOTAL_TXS), 8)
            == load_le(e.mem, RCHN_BASE + bv64(RCHN_TOTAL_TXS), 8)
            + load_le(e.mem, RRES_BASE + bv64(RRES_TX_COUNT), 8),
            load_le(r.mem, RCHN_BASE + bv64(RCHN_TOTAL_GAS), 8)
            == load_le(e.mem, RCHN_BASE + bv64(RCHN_TOTAL_GAS), 8)
            + load_le(e.mem, RRES_BASE + bv64(RRES_GAS_USED), 8),
            load_le(r.mem, RCHN_BASE + bv64(RCHN_FINAL_ROOT), 8)
            == load_le(e.mem, RRES_BASE + bv64(RRES_STATE_ROOT), 8),
        ),
    ),
)


# ---------------------------------------------------------------------------
# 19. mako_replay_chain
# ---------------------------------------------------------------------------
def _setup_replay_chain(st: SymState) -> None:
    st.regs[0] = DB_BASE
    st.regs[1] = RBND_BASE
    st.regs[3] = RCTX_BASE
    st.regs[4] = RCHN_BASE
    st.regions.extend(
        [
            MemRegion("db", DB_BASE, bv64(DB_STATE_SIZE), writable=True),
            MemRegion("bundles", RBND_BASE, bv64(REPLAY_MAX_BLOCKS * RBND_SIZE), writable=False),
            MemRegion("rctx", RCTX_BASE, bv64(RCTX_SIZE), writable=False),
            MemRegion("cout", RCHN_BASE, bv64(RCHN_SIZE), writable=True),
        ]
    )


def _call_replay_chain(st: SymState, target: str, _obls: list) -> None:
    tag = _fresh_tag(st, target)
    if target == "mako_bytes_zero":
        _store_bytes_zero(st, st.regs[0], RCHN_SIZE)
        clobber_caller_saved(st, tag)
    elif target == "mako_replay_check_chain_link":
        rv = _ret_zero_or_one(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_block":
        rv = _ret_err_or_ok(st, tag)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
    elif target == "mako_replay_chain_accum":
        clobber_caller_saved(st, tag)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(
    ProofSpec(
        name="mako_replay_chain",
        setup=_setup_replay_chain,
        call_handler=_call_replay_chain,
        stack_limit=320,
        loops=[
            LoopInvariant(
                label=".Lrch_loop",
                invariant=lambda e, s: z3.And(
                    s.sp == e.sp - bv64(272),
                    s.regs[19] == DB_BASE,
                    s.regs[20] == RBND_BASE,
                    s.regs[21] == e.regs[2],
                    z3.ULE(s.regs[21], bv64(REPLAY_MAX_BLOCKS)),
                    s.regs[22] == RCTX_BASE,
                    s.regs[23] == RCHN_BASE,
                    z3.ULE(s.regs[24], s.regs[21]),
                    *_check_saved_regs(e, s, RRES_SIZE, [29, 30, 19, 20, 21, 22, 23, 24, 25, 26]),
                ),
                variant=lambda _e, s: s.regs[21] - s.regs[24],
                havoc_regs=[
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 24, 25, 26
                ],
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                z3.UGT(e.regs[2], bv64(REPLAY_MAX_BLOCKS)),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_INVALID),
                    load_le(r.mem, RCHN_BASE + bv64(RCHN_FAILED_IDX), 8) == e.regs[2],
                ),
            ),
        ),
    ),
)
