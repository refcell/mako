"""100% formal machine-code proofs for src/consensus/derive/providers_cache.S.

Verifies all 37 functions:
  - Group 1 (9 fns): pipeline error classifiers + bounded 32-slot L1 BlockInfo LRU cache
  - Group 2 (8 fns): bounded 32-slot L2 L2BlockInfo + SystemConfig LRU cache
  - Group 3 (8 fns): Beacon Blob primary-to-fallback DA selector + Beacon JSON parsers
  - Group 4 (12 fns): L1 JSON-RPC block & receipt response parsers (zero-heap bump arena)
"""

from __future__ import annotations

import z3
from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# ---------------------------------------------------------------------------
# Constants mirroring src/consensus/consensus.inc, layout.inc, rpc_defs.inc
# ---------------------------------------------------------------------------
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_IO = -12
MAKO_ERR_NOT_FOUND = -13

MAKO_PCACHE_CAP = 32
MAKO_PCACHE_F_CANON = 1
MAKO_PCACHE_F_HAS_SYSCFG = 2

MAKO_PERR_OK = 0
MAKO_PERR_TEMP = 1
MAKO_PERR_RESET = 2

BINFO_HASH = 0
BINFO_PARENT_HASH = 32
BINFO_NUMBER = 64
BINFO_TIMESTAMP = 72
BINFO_SIZE = 80

L2BINFO_HASH = 0
L2BINFO_NUMBER = 64
L2BINFO_SIZE = 128

SYSCFG_SIZE = 160

L1CE_TICK = 80
L1CE_FLAGS = 88
L1CE_SIZE = 96

L1C_TICK = 0
L1C_COUNT = 8
L1C_HITS = 16
L1C_MISSES = 24
L1C_EVICTIONS = 32
L1C_TRUST_RPC = 40
L1C_ENTRIES = 48
L1C_SIZE = 3120

L2CE_SYSCFG = 128
L2CE_TICK = 288
L2CE_FLAGS = 296
L2CE_SIZE = 304

L2C_TICK = 0
L2C_COUNT = 8
L2C_HITS = 16
L2C_MISSES = 24
L2C_EVICTIONS = 32
L2C_TRUST_RPC = 40
L2C_ENTRIES = 48
L2C_SIZE = 9776

MAKO_BEACON_MAX_BLOBS = 64
MAKO_BLOB_SRC_PRIMARY = 0
MAKO_BLOB_SRC_FALLBACK = 1
MAKO_BLOB_ACT_DONE = 0
MAKO_BLOB_ACT_TRY_FALLBACK = 1
MAKO_BLOB_ACT_TRY_PRIMARY = 2
MAKO_BLOB_ACT_RESET = 3
MAKO_BLOB_ACT_RETRY_TEMP = 4
MAKO_BLOBSEL_DEF_FAIL_THRESH = 3
MAKO_BLOBSEL_DEF_COOLDOWN_NS = 30_000_000_000

BSEL_GENESIS_TIME = 0
BSEL_SLOT_INTERVAL = 8
BSEL_HAS_FALLBACK = 16
BSEL_FALLBACK_ACTIVE = 24
BSEL_PRI_FAILURES = 32
BSEL_PRI_FAIL_THRESH = 40
BSEL_PRI_COOLDOWN_NS = 48
BSEL_PRI_DEMOTED_NS = 56
BSEL_TOTAL_PRI_OK = 64
BSEL_TOTAL_PRI_ERR = 72
BSEL_TOTAL_FB_OK = 80
BSEL_TOTAL_FB_ERR = 88
BSEL_TOTAL_SLOT_404 = 96
BSEL_LAST_SLOT = 104
BSEL_LAST_HTTP_STATUS = 112
BSEL_LAST_SRC = 120
BSEL_SIZE = 144

BFIN_PRI_SC = 0
BFIN_PRI_CNT = 8
BFIN_PRI_STATUS = 16
BFIN_FB_SC = 24
BFIN_FB_CNT = 32
BFIN_FB_STATUS = 40
BFIN_SIZE = 48

LOG_ADDR = 0
LOG_NUM_TOPICS = 24
LOG_TOPICS = 32
LOG_DATA = 160
LOG_SIZE = 176

RECEIPT_FLAGS = 0
RECEIPT_STATUS = 8
RECEIPT_CUM_GAS = 16
RECEIPT_LOGS = 24
RECEIPT_TX_TYPE = 304
RECEIPT_SIZE = 320
RECEIPT_FLAG_STATUS = 1

RPC_RESP_RESULT_OFF = 16
RPC_RESP_RESULT_LEN = 24
RPC_RESP_FLAGS = 56
RPC_RESP_FLAG_OK = 1
RPC_RESP_SIZE = 64

RARN_LOGS_PTR = 0
RARN_LOGS_CAP = 8
RARN_LOGS_USED = 16
RARN_DATA_PTR = 24
RARN_DATA_CAP = 32
RARN_DATA_USED = 40
RARN_SIZE = 48

MAKO_L1RPC_MAX_TOPICS = 4
MAKO_L1RPC_MAX_LOGS_PER_RCPT = 128
MAKO_L1RPC_MAX_RCPTS = 512

# Disjoint concrete memory map (all < 0x80000000; stack pinned >= 0x80000000).
STR_BASE = 0x10000000
BUF_BASE = 0x20000000
BUF_SIZE = 4096
CACHE_BASE = 0x30000000
OUT_BASE = 0x40000000
AUX_BASE = 0x50000000
LOGS_BASE = 0x60000000
LOGS_MAX_BYTES = MAKO_L1RPC_MAX_LOGS_PER_RCPT * LOG_SIZE
DATA_BASE = 0x68000000
DATA_MAX_BYTES = 4096
RCPTS_MAX_BYTES = MAKO_L1RPC_MAX_RCPTS * RECEIPT_SIZE

PRV_STR_SYMS = (
    ("mako_prv_k_hash", 0),
    ("mako_prv_k_parent_hash", 16),
    ("mako_prv_k_number", 32),
    ("mako_prv_k_timestamp", 48),
    ("mako_prv_k_address", 64),
    ("mako_prv_k_topics", 80),
    ("mako_prv_k_data", 96),
    ("mako_prv_k_status", 112),
    ("mako_prv_k_cum_gas", 128),
    ("mako_prv_k_type", 144),
    ("mako_prv_k_logs", 160),
    ("mako_prv_k_genesis_time", 176),
    ("mako_prv_k_secs_per_slot", 192),
)

_SYM_CTR = [0]


def _fresh(prefix: str) -> z3.BitVecRef:
    _SYM_CTR[0] += 1
    return z3.BitVec(f"{prefix}_{_SYM_CTR[0]}", 64)


def _pin_stack(st: SymState, stack_limit: int = 256) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _add_str_region(st: SymState) -> None:
    st.regions.append(MemRegion("prv_strs", bv64(STR_BASE), 256, writable=False))
    for sym, off in PRV_STR_SYMS:
        st.sym_addrs[sym] = bv64(STR_BASE + off)


def _slice_ok(st: SymState, ptr: z3.BitVecRef, n: z3.BitVecRef, writable: bool) -> z3.BoolRef:
    in_any: list[z3.BoolRef] = []
    for r in st.regions:
        if writable and not r.writable:
            continue
        rlen = bv64(r.length)
        in_any.append(
            z3.And(
                z3.UGE(ptr, r.base),
                z3.ULE(n, rlen),
                z3.ULE(ptr - r.base, rlen - n),
            )
        )
    sbot = st.stack_top - bv64(st.stack_limit)
    slen = bv64(st.stack_limit)
    in_any.append(
        z3.And(
            z3.UGE(ptr, sbot),
            z3.ULE(n, slen),
            z3.ULE(ptr - sbot, slen - n),
        )
    )
    return z3.Or(*in_any)


def _guard(st: SymState, obligations: list, tag: str, cond: z3.BoolRef) -> None:
    obligations.append((tag, z3.Implies(z3.And(*st.path_conds), cond)))


def _mem_safe(st: SymState, obligations: list, tag: str, ptr, size, writable: bool) -> None:
    sz = bv64(size) if isinstance(size, int) else size
    _guard(st, obligations, tag, _slice_ok(st, ptr, sz, writable))


def _saved_frame_eq(entry: SymState, st: SymState, frame: int, regs: tuple[int, ...]) -> list:
    eqs: list[z3.BoolRef] = [
        st.sp == entry.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == entry.regs[r])
    return eqs


# ===========================================================================
# Group 1: Pipeline Error Classifiers & Bounded L1 BlockInfo LRU Cache
# ===========================================================================

def _spec_l1prov_err_kind() -> ProofSpec:
    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        err = entry.regs[0]
        by_h = entry.regs[1]
        r = st.regs[0]
        is_ok = err >= bv64(0)
        is_nf = err == bv64(MAKO_ERR_NOT_FOUND)
        return z3.And(
            z3.Implies(is_ok, r == bv64(MAKO_PERR_OK)),
            z3.Implies(z3.And(is_nf, by_h != bv64(0)), r == bv64(MAKO_PERR_RESET)),
            z3.Implies(z3.And(is_nf, by_h == bv64(0)), r == bv64(MAKO_PERR_TEMP)),
            z3.Implies(z3.And(err < bv64(0), z3.Not(is_nf)), r == bv64(MAKO_PERR_TEMP)),
        )

    return ProofSpec(name="mako_l1prov_err_kind", postcond=postcond)


def _spec_l2prov_err_kind() -> ProofSpec:
    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        err = entry.regs[0]
        r = st.regs[0]
        return z3.And(
            z3.Implies(err >= bv64(0), r == bv64(MAKO_PERR_OK)),
            z3.Implies(err == bv64(MAKO_ERR_NOT_FOUND), r == bv64(MAKO_PERR_RESET)),
            z3.Implies(
                z3.And(err < bv64(0), err != bv64(MAKO_ERR_NOT_FOUND)),
                r == bv64(MAKO_PERR_TEMP),
            ),
        )

    return ProofSpec(name="mako_l2prov_err_kind", postcond=postcond)


def _spec_l1cache_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_bytes_zero"
        _mem_safe(st, obligations, "l1c_zero", st.regs[0], st.regs[1], True)
        clobber_caller_saved(st, "bz")

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        exp_trust = z3.If(entry.regs[1] != bv64(0), bv64(1), bv64(0))
        return z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, bv64(CACHE_BASE + L1C_TRUST_RPC), 8) == exp_trust,
        )

    return ProofSpec(
        name="mako_l1cache_init", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l1cache_find_hash() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=False))
        st.regions.append(MemRegion("hash", bv64(AUX_BASE), 32, writable=False))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(AUX_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_u256_eq"
        _mem_safe(st, obligations, "u256_a", st.regs[0], 32, False)
        _mem_safe(st, obligations, "u256_b", st.regs[1], 32, False)
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(_fresh("eq_bit") == bv64(0), bv64(0), bv64(1))

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        idx = st.regs[21]
        cur = st.regs[19]
        return z3.And(
            *_saved_frame_eq(entry, st, 48, (19, 20, 21)),
            z3.ULE(idx, bv64(MAKO_PCACHE_CAP)),
            cur == bv64(CACHE_BASE + L1C_ENTRIES) + idx * bv64(L1CE_SIZE),
            st.regs[20] == bv64(AUX_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[21]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(r, bv64(MAKO_PCACHE_CAP)))

    return ProofSpec(
        name="mako_l1cache_find_hash",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll1fh_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(19)) + (19, 21),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_l1cache_select_victim() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=False))
        st.regs[0] = bv64(CACHE_BASE)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[3]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            st.regs[2] == bv64(CACHE_BASE + L1C_ENTRIES) + i * bv64(L1CE_SIZE),
            z3.ULT(st.regs[4], bv64(MAKO_PCACHE_CAP)),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[3]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULT(st.regs[0], bv64(MAKO_PCACHE_CAP)),
            z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(1)),
        )

    return ProofSpec(
        name="mako_l1cache_select_victim",
        setup=setup,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll1sv_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(2, 3, 4, 5, 6),
                havoc_mem=False,
                havoc_sp=False,
            ),
        ),
    )


def _spec_l1cache_get_by_hash() -> ProofSpec:
    fh_res = _fresh("l1gh_fh")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=True))
        st.regions.append(MemRegion("hash", bv64(AUX_BASE), 32, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), BINFO_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(AUX_BASE)
        st.regs[2] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_l1cache_find_hash":
            _mem_safe(st, obligations, "fh_c", st.regs[0], L1C_SIZE, False)
            _mem_safe(st, obligations, "fh_h", st.regs[1], 32, False)
            clobber_caller_saved(st, "fh")
            st.regs[0] = fh_res
            st.path_conds.append(
                z3.Or(fh_res == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)))
            )
        elif target == "mako_bytes_copy":
            _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
            _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "cp")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        hits0 = load_le(entry.mem, bv64(CACHE_BASE + L1C_HITS), 8)
        miss0 = load_le(entry.mem, bv64(CACHE_BASE + L1C_MISSES), 8)
        hits1 = load_le(st.mem, bv64(CACHE_BASE + L1C_HITS), 8)
        miss1 = load_le(st.mem, bv64(CACHE_BASE + L1C_MISSES), 8)
        return z3.And(
            z3.Implies(
                fh_res == bv64(MAKO_ERR_NOT_FOUND),
                z3.And(st.regs[0] == bv64(MAKO_ERR_NOT_FOUND), miss1 == miss0 + bv64(1)),
            ),
            z3.Implies(
                z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)),
                z3.And(st.regs[0] == bv64(MAKO_OK), hits1 == hits0 + bv64(1)),
            ),
        )

    return ProofSpec(
        name="mako_l1cache_get_by_hash", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l1cache_get_by_num() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=True))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), BINFO_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[2] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_bytes_copy"
        _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
        _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, "cp")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[4]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            st.regs[3] == bv64(CACHE_BASE + L1C_ENTRIES) + i * bv64(L1CE_SIZE),
            st.regs[0] == bv64(CACHE_BASE),
            st.regs[1] == entry.regs[1],
            st.regs[2] == bv64(OUT_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[4]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND))

    return ProofSpec(
        name="mako_l1cache_get_by_num",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll1gn_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(3, 4, 5, 6, 7),
                havoc_mem=False,
                havoc_sp=False,
            ),
        ),
    )


def _spec_l1cache_put() -> ProofSpec:
    fh_res = _fresh("l1p_fh")
    sv_idx = _fresh("l1p_idx")
    sv_ev = _fresh("l1p_ev")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=True))
        st.regions.append(MemRegion("blk", bv64(BUF_BASE), BINFO_SIZE, writable=False))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(BUF_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_l1cache_find_hash":
            _mem_safe(st, obligations, "fh_c", st.regs[0], L1C_SIZE, False)
            _mem_safe(st, obligations, "fh_h", st.regs[1], 32, False)
            clobber_caller_saved(st, "fh")
            st.regs[0] = fh_res
            st.path_conds.append(
                z3.Or(fh_res == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)))
            )
        elif target == "mako_l1cache_select_victim":
            _mem_safe(st, obligations, "sv_c", st.regs[0], L1C_SIZE, False)
            clobber_caller_saved(st, "sv")
            st.regs[0] = sv_idx
            st.regs[1] = sv_ev
            st.path_conds.append(z3.ULT(sv_idx, bv64(MAKO_PCACHE_CAP)))
            st.path_conds.append(z3.Or(sv_ev == bv64(0), sv_ev == bv64(1)))
        elif target == "mako_bytes_copy":
            _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
            _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "cp")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        cnt0 = load_le(entry.mem, bv64(CACHE_BASE + L1C_COUNT), 8)
        ev0 = load_le(entry.mem, bv64(CACHE_BASE + L1C_EVICTIONS), 8)
        cnt1 = load_le(st.mem, bv64(CACHE_BASE + L1C_COUNT), 8)
        ev1 = load_le(st.mem, bv64(CACHE_BASE + L1C_EVICTIONS), 8)
        is_new = fh_res == bv64(MAKO_ERR_NOT_FOUND)
        return z3.And(
            st.regs[0] == bv64(MAKO_OK),
            z3.Implies(z3.And(is_new, sv_ev == bv64(0)), cnt1 == cnt0 + bv64(1)),
            z3.Implies(z3.And(is_new, sv_ev == bv64(1)), ev1 == ev0 + bv64(1)),
        )

    return ProofSpec(
        name="mako_l1cache_put", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l1cache_invalidate_from() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l1c", bv64(CACHE_BASE), L1C_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[3]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            z3.ULE(st.regs[4], i),
            st.regs[2] == bv64(CACHE_BASE + L1C_ENTRIES) + i * bv64(L1CE_SIZE),
            st.regs[0] == bv64(CACHE_BASE),
            st.regs[1] == entry.regs[1],
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[3]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.ULE(st.regs[0], bv64(MAKO_PCACHE_CAP))

    return ProofSpec(
        name="mako_l1cache_invalidate_from",
        setup=setup,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll1inv_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(2, 3, 4, 5, 6, 7),
                havoc_mem=True,
                havoc_sp=False,
            ),
        ),
    )


# ===========================================================================
# Group 2: Bounded L2 Chain Provider LRU Cache (L2BlockInfo + SystemConfig)
# ===========================================================================

def _spec_l2cache_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_bytes_zero"
        _mem_safe(st, obligations, "l2c_zero", st.regs[0], st.regs[1], True)
        clobber_caller_saved(st, "bz")

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        exp_trust = z3.If(entry.regs[1] != bv64(0), bv64(1), bv64(0))
        return z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, bv64(CACHE_BASE + L2C_TRUST_RPC), 8) == exp_trust,
        )

    return ProofSpec(
        name="mako_l2cache_init", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l2cache_find_hash() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=False))
        st.regions.append(MemRegion("hash", bv64(AUX_BASE), 32, writable=False))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(AUX_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_u256_eq"
        _mem_safe(st, obligations, "u256_a", st.regs[0], 32, False)
        _mem_safe(st, obligations, "u256_b", st.regs[1], 32, False)
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(_fresh("eq_bit") == bv64(0), bv64(0), bv64(1))

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        idx = st.regs[21]
        return z3.And(
            *_saved_frame_eq(entry, st, 48, (19, 20, 21)),
            z3.ULE(idx, bv64(MAKO_PCACHE_CAP)),
            st.regs[19] == bv64(CACHE_BASE + L2C_ENTRIES) + idx * bv64(L2CE_SIZE),
            st.regs[20] == bv64(AUX_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[21]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(r, bv64(MAKO_PCACHE_CAP)))

    return ProofSpec(
        name="mako_l2cache_find_hash",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll2fh_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(19)) + (19, 21),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_l2cache_select_victim() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=False))
        st.regs[0] = bv64(CACHE_BASE)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[3]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            st.regs[2] == bv64(CACHE_BASE + L2C_ENTRIES) + i * bv64(L2CE_SIZE),
            z3.ULT(st.regs[4], bv64(MAKO_PCACHE_CAP)),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[3]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULT(st.regs[0], bv64(MAKO_PCACHE_CAP)),
            z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(1)),
        )

    return ProofSpec(
        name="mako_l2cache_select_victim",
        setup=setup,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll2sv_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(2, 3, 4, 5, 6),
                havoc_mem=False,
                havoc_sp=False,
            ),
        ),
    )


def _spec_l2cache_get_info_by_hash() -> ProofSpec:
    fh_res = _fresh("l2gh_fh")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regions.append(MemRegion("hash", bv64(AUX_BASE), 32, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), L2BINFO_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(AUX_BASE)
        st.regs[2] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_l2cache_find_hash":
            _mem_safe(st, obligations, "fh_c", st.regs[0], L2C_SIZE, False)
            _mem_safe(st, obligations, "fh_h", st.regs[1], 32, False)
            clobber_caller_saved(st, "fh")
            st.regs[0] = fh_res
            st.path_conds.append(
                z3.Or(fh_res == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)))
            )
        elif target == "mako_bytes_copy":
            _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
            _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "cp")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        hits0 = load_le(entry.mem, bv64(CACHE_BASE + L2C_HITS), 8)
        miss0 = load_le(entry.mem, bv64(CACHE_BASE + L2C_MISSES), 8)
        hits1 = load_le(st.mem, bv64(CACHE_BASE + L2C_HITS), 8)
        miss1 = load_le(st.mem, bv64(CACHE_BASE + L2C_MISSES), 8)
        return z3.And(
            z3.Implies(
                fh_res == bv64(MAKO_ERR_NOT_FOUND),
                z3.And(st.regs[0] == bv64(MAKO_ERR_NOT_FOUND), miss1 == miss0 + bv64(1)),
            ),
            z3.Implies(
                z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)),
                z3.And(st.regs[0] == bv64(MAKO_OK), hits1 == hits0 + bv64(1)),
            ),
        )

    return ProofSpec(
        name="mako_l2cache_get_info_by_hash",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l2cache_get_info_by_num() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), L2BINFO_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[2] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_bytes_copy"
        _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
        _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, "cp")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[4]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            st.regs[3] == bv64(CACHE_BASE + L2C_ENTRIES) + i * bv64(L2CE_SIZE),
            st.regs[0] == bv64(CACHE_BASE),
            st.regs[1] == entry.regs[1],
            st.regs[2] == bv64(OUT_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[4]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND))

    return ProofSpec(
        name="mako_l2cache_get_info_by_num",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll2gn_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(3, 4, 5, 6, 7),
                havoc_mem=False,
                havoc_sp=False,
            ),
        ),
    )


def _spec_l2cache_get_syscfg_by_hash() -> ProofSpec:
    fh_res = _fresh("l2gs_fh")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regions.append(MemRegion("hash", bv64(AUX_BASE), 32, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), SYSCFG_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(AUX_BASE)
        st.regs[2] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_l2cache_find_hash":
            _mem_safe(st, obligations, "fh_c", st.regs[0], L2C_SIZE, False)
            _mem_safe(st, obligations, "fh_h", st.regs[1], 32, False)
            clobber_caller_saved(st, "fh")
            st.regs[0] = fh_res
            st.path_conds.append(
                z3.Or(fh_res == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)))
            )
        elif target == "mako_bytes_copy":
            _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
            _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "cp")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND))

    return ProofSpec(
        name="mako_l2cache_get_syscfg_by_hash",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l2cache_put() -> ProofSpec:
    fh_res = _fresh("l2p_fh")
    sv_idx = _fresh("l2p_idx")
    sv_ev = _fresh("l2p_ev")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regions.append(MemRegion("info", bv64(BUF_BASE), L2BINFO_SIZE, writable=False))
        st.regions.append(MemRegion("sc", bv64(OUT_BASE), SYSCFG_SIZE, writable=False))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(BUF_BASE)
        # x2 is either NULL or OUT_BASE
        st.path_conds.append(z3.Or(st.regs[2] == bv64(0), st.regs[2] == bv64(OUT_BASE)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_l2cache_find_hash":
            _mem_safe(st, obligations, "fh_c", st.regs[0], L2C_SIZE, False)
            _mem_safe(st, obligations, "fh_h", st.regs[1], 32, False)
            clobber_caller_saved(st, "fh")
            st.regs[0] = fh_res
            st.path_conds.append(
                z3.Or(fh_res == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(fh_res, bv64(MAKO_PCACHE_CAP)))
            )
        elif target == "mako_l2cache_select_victim":
            _mem_safe(st, obligations, "sv_c", st.regs[0], L2C_SIZE, False)
            clobber_caller_saved(st, "sv")
            st.regs[0] = sv_idx
            st.regs[1] = sv_ev
            st.path_conds.append(z3.ULT(sv_idx, bv64(MAKO_PCACHE_CAP)))
            st.path_conds.append(z3.Or(sv_ev == bv64(0), sv_ev == bv64(1)))
        elif target == "mako_bytes_copy":
            _mem_safe(st, obligations, "cp_dst", st.regs[0], st.regs[2], True)
            _mem_safe(st, obligations, "cp_src", st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "cp")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        cnt0 = load_le(entry.mem, bv64(CACHE_BASE + L2C_COUNT), 8)
        ev0 = load_le(entry.mem, bv64(CACHE_BASE + L2C_EVICTIONS), 8)
        cnt1 = load_le(st.mem, bv64(CACHE_BASE + L2C_COUNT), 8)
        ev1 = load_le(st.mem, bv64(CACHE_BASE + L2C_EVICTIONS), 8)
        is_new = fh_res == bv64(MAKO_ERR_NOT_FOUND)
        return z3.And(
            st.regs[0] == bv64(MAKO_OK),
            z3.Implies(z3.And(is_new, sv_ev == bv64(0)), cnt1 == cnt0 + bv64(1)),
            z3.Implies(z3.And(is_new, sv_ev == bv64(1)), ev1 == ev0 + bv64(1)),
        )

    return ProofSpec(
        name="mako_l2cache_put", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l2cache_invalidate_from() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("l2c", bv64(CACHE_BASE), L2C_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[3]
        return z3.And(
            z3.ULE(i, bv64(MAKO_PCACHE_CAP)),
            z3.ULE(st.regs[4], i),
            st.regs[2] == bv64(CACHE_BASE + L2C_ENTRIES) + i * bv64(L2CE_SIZE),
            st.regs[0] == bv64(CACHE_BASE),
            st.regs[1] == entry.regs[1],
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_PCACHE_CAP) - st.regs[3]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.ULE(st.regs[0], bv64(MAKO_PCACHE_CAP))

    return ProofSpec(
        name="mako_l2cache_invalidate_from",
        setup=setup,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Ll2inv_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(2, 3, 4, 5, 6, 7),
                havoc_mem=True,
                havoc_sp=False,
            ),
        ),
    )


# ===========================================================================
# Group 3: Beacon Blob Primary-to-Fallback DA Selector & Beacon JSON Parsers
# ===========================================================================

def _spec_blobsel_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("sel", bv64(CACHE_BASE), BSEL_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_bytes_zero"
        _mem_safe(st, obligations, "sel_zero", st.regs[0], st.regs[1], True)
        clobber_caller_saved(st, "bz")

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        slot = entry.regs[2]
        exp_fb = z3.If(entry.regs[3] != bv64(0), bv64(1), bv64(0))
        return z3.And(
            z3.Implies(slot == bv64(0), st.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                slot != bv64(0),
                z3.And(
                    st.regs[0] == bv64(MAKO_OK),
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_GENESIS_TIME), 8) == entry.regs[1],
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_SLOT_INTERVAL), 8) == slot,
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_HAS_FALLBACK), 8) == exp_fb,
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_PRI_FAIL_THRESH), 8)
                    == bv64(MAKO_BLOBSEL_DEF_FAIL_THRESH),
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_PRI_COOLDOWN_NS), 8)
                    == bv64(MAKO_BLOBSEL_DEF_COOLDOWN_NS),
                ),
            ),
        )

    return ProofSpec(
        name="mako_blobsel_init", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_blobsel_pick_source() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("sel", bv64(CACHE_BASE), BSEL_SIZE, writable=False))
        st.regs[0] = bv64(CACHE_BASE)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        has_fb = load_le(entry.mem, bv64(CACHE_BASE + BSEL_HAS_FALLBACK), 8)
        fb_act = load_le(entry.mem, bv64(CACHE_BASE + BSEL_FALLBACK_ACTIVE), 8)
        cd = load_le(entry.mem, bv64(CACHE_BASE + BSEL_PRI_COOLDOWN_NS), 8)
        dem = load_le(entry.mem, bv64(CACHE_BASE + BSEL_PRI_DEMOTED_NS), 8)
        now = entry.regs[1]
        use_fb = z3.And(
            has_fb != bv64(0),
            fb_act != bv64(0),
            z3.Or(z3.ULT(now, dem), z3.ULT(now - dem, cd)),
        )
        return z3.And(
            z3.Implies(use_fb, st.regs[0] == bv64(MAKO_BLOB_SRC_FALLBACK)),
            z3.Implies(z3.Not(use_fb), st.regs[0] == bv64(MAKO_BLOB_SRC_PRIMARY)),
        )

    return ProofSpec(name="mako_blobsel_pick_source", setup=setup, postcond=postcond)


def _spec_blobsel_record_outcome() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("sel", bv64(CACHE_BASE), BSEL_SIZE, writable=True))
        st.regs[0] = bv64(CACHE_BASE)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        src = entry.regs[1]
        status = entry.regs[2]
        mask = entry.regs[4]
        has_fb = load_le(entry.mem, bv64(CACHE_BASE + BSEL_HAS_FALLBACK), 8)
        r = st.regs[0]
        is_200 = status == bv64(200)
        is_404 = status == bv64(404)
        fb_tried = (mask & bv64(2)) != bv64(0)
        pri_tried = (mask & bv64(1)) != bv64(0)
        term_act = z3.If(is_404, bv64(MAKO_BLOB_ACT_RESET), bv64(MAKO_BLOB_ACT_RETRY_TEMP))
        return z3.And(
            load_le(st.mem, bv64(CACHE_BASE + BSEL_LAST_HTTP_STATUS), 8) == status,
            load_le(st.mem, bv64(CACHE_BASE + BSEL_LAST_SRC), 8) == src,
            z3.Implies(is_200, r == bv64(MAKO_BLOB_ACT_DONE)),
            z3.Implies(
                z3.And(is_200, src == bv64(0)),
                z3.And(
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_FALLBACK_ACTIVE), 8) == bv64(0),
                    load_le(st.mem, bv64(CACHE_BASE + BSEL_PRI_FAILURES), 8) == bv64(0),
                ),
            ),
            z3.Implies(
                z3.And(z3.Not(is_200), src == bv64(0), has_fb != bv64(0), z3.Not(fb_tried)),
                r == bv64(MAKO_BLOB_ACT_TRY_FALLBACK),
            ),
            z3.Implies(
                z3.And(z3.Not(is_200), src == bv64(0), z3.Or(has_fb == bv64(0), fb_tried)),
                r == term_act,
            ),
            z3.Implies(
                z3.And(z3.Not(is_200), src != bv64(0), z3.Not(pri_tried)),
                r == bv64(MAKO_BLOB_ACT_TRY_PRIMARY),
            ),
            z3.Implies(
                z3.And(z3.Not(is_200), src != bv64(0), pri_tried),
                r == term_act,
            ),
        )

    return ProofSpec(name="mako_blobsel_record_outcome", setup=setup, postcond=postcond)


def _spec_blobsel_try_one() -> ProofSpec:
    val_res = _fresh("bsto_val")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("inp", bv64(AUX_BASE), BFIN_SIZE, writable=False))
        st.regions.append(MemRegion("vh", bv64(BUF_BASE), 2048, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), 512, writable=True))
        st.regs[1] = bv64(AUX_BASE)
        st.regs[2] = bv64(BUF_BASE)
        st.regs[4] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[3], bv64(MAKO_BEACON_MAX_BLOBS)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_blob_filter_and_validate"
        _mem_safe(st, obligations, "bfv_out", st.regs[0], st.regs[4] * bv64(8), True)
        _mem_safe(st, obligations, "bfv_vh", st.regs[3], st.regs[4] * bv64(32), False)
        clobber_caller_saved(st, "bfv")
        st.regs[0] = val_res

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        pri_st = load_le(entry.mem, bv64(AUX_BASE + BFIN_PRI_STATUS), 8)
        fb_st = load_le(entry.mem, bv64(AUX_BASE + BFIN_FB_STATUS), 8)
        http = z3.If(entry.regs[0] == bv64(0), pri_st, fb_st)
        return z3.And(
            z3.Implies(
                http != bv64(200),
                z3.And(st.regs[0] == bv64(MAKO_ERR_IO), st.regs[1] == http),
            ),
            z3.Implies(
                z3.And(http == bv64(200), val_res >= bv64(0)),
                z3.And(st.regs[0] == val_res, st.regs[1] == bv64(200)),
            ),
            z3.Implies(
                z3.And(http == bv64(200), val_res < bv64(0)),
                z3.And(st.regs[0] == val_res, st.regs[1] == bv64(502)),
            ),
        )

    return ProofSpec(
        name="mako_blobsel_try_one", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_blobsel_fetch_blobs() -> ProofSpec:
    slot_err = _fresh("bsfb_serr")
    slot_val = _fresh("bsfb_sval")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("sel", bv64(CACHE_BASE), BSEL_SIZE, writable=True))
        st.regions.append(MemRegion("blk", bv64(LOGS_BASE), BINFO_SIZE, writable=False))
        st.regions.append(MemRegion("vh", bv64(BUF_BASE), 2048, writable=False))
        st.regions.append(MemRegion("inp", bv64(AUX_BASE), BFIN_SIZE, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), 512, writable=True))
        st.regs[0] = bv64(CACHE_BASE)
        st.regs[1] = bv64(LOGS_BASE)
        st.regs[2] = bv64(BUF_BASE)
        st.regs[4] = bv64(AUX_BASE)
        st.regs[5] = bv64(OUT_BASE)

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_beacon_slot_for_time":
            clobber_caller_saved(st, "slot")
            st.regs[0] = slot_err
            st.regs[1] = slot_val
        elif target == "mako_blobsel_pick_source":
            _mem_safe(st, obligations, "pick_sel", st.regs[0], BSEL_SIZE, False)
            clobber_caller_saved(st, "pick")
            st.regs[0] = z3.If(_fresh("src") == bv64(0), bv64(0), bv64(1))
        elif target == "mako_blobsel_try_one":
            _mem_safe(st, obligations, "to_inp", st.regs[1], BFIN_SIZE, False)
            _mem_safe(st, obligations, "to_vh", st.regs[2], st.regs[3] * bv64(32), False)
            _mem_safe(st, obligations, "to_out", st.regs[4], st.regs[3] * bv64(8), True)
            clobber_caller_saved(st, "to")
            st.regs[0] = _fresh("to_res")
            st.regs[1] = _fresh("to_st")
        elif target == "mako_blobsel_record_outcome":
            _mem_safe(st, obligations, "rec_sel", st.regs[0], BSEL_SIZE, True)
            clobber_caller_saved(st, "rec")
            act = _fresh("act")
            st.regs[0] = act
            st.path_conds.append(z3.ULE(act, bv64(MAKO_BLOB_ACT_RETRY_TEMP)))
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        hc = entry.regs[3]
        return z3.And(
            z3.Implies(
                z3.UGT(hc, bv64(MAKO_BEACON_MAX_BLOBS)), st.regs[0] == bv64(MAKO_ERR_BOUNDS)
            ),
            z3.Implies(hc == bv64(0), st.regs[0] == bv64(0)),
            z3.Implies(
                z3.And(hc != bv64(0), z3.ULE(hc, bv64(MAKO_BEACON_MAX_BLOBS)), slot_err < bv64(0)),
                st.regs[0] == slot_err,
            ),
        )

    return ProofSpec(
        name="mako_blobsel_fetch_blobs", setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_beacon_parse_u64_data_field() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        _add_str_region(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("key", bv64(AUX_BASE), 64, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), 8, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(AUX_BASE)
        st.regs[4] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[3], bv64(64)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_json_obj_get":
            _mem_safe(st, obligations, "jg_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "jg_key", st.regs[3], st.regs[4], False)
            _mem_safe(st, obligations, "jg_vo", st.regs[5], 8, True)
            _mem_safe(st, obligations, "jg_vl", st.regs[6], 8, True)
            total = st.regs[2]
            vo_p, vl_p = st.regs[5], st.regs[6]
            clobber_caller_saved(st, "jg")
            rc = _fresh("jg_rc")
            vo = _fresh("jg_vo")
            vl = _fresh("jg_vl")
            st.mem = st.mem.store(vo_p, vo, 8)
            st.mem = st.mem.store(vl_p, vl, 8)
            st.path_conds.append(
                z3.Implies(
                    rc == bv64(0),
                    z3.And(z3.ULE(vo, total), z3.ULE(vl, total - vo)),
                )
            )
            st.regs[0] = rc
        elif target == "mako_eng_check_quoted":
            _mem_safe(st, obligations, "cq_tok", st.regs[0], st.regs[1], False)
            tok_len = st.regs[1]
            clobber_caller_saved(st, "cq")
            rc = _fresh("cq_rc")
            st.path_conds.append(z3.Implies(rc == bv64(0), z3.UGE(tok_len, bv64(2))))
            st.regs[0] = rc
        elif target == "mako_dec_to_u64":
            _mem_safe(st, obligations, "dec_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "dec_out", st.regs[2], 8, True)
            clobber_caller_saved(st, "dec")
            st.regs[0] = _fresh("dec_rc")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID))

    return ProofSpec(
        name="mako_beacon_parse_u64_data_field",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_beacon_parse_wrapper(fn_name: str, key_sym: str, key_len: int) -> ProofSpec:
    inner_rc = _fresh(f"{fn_name}_rc")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        _add_str_region(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), 8, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_beacon_parse_u64_data_field"
        _guard(st, obligations, "wrap_key", st.regs[2] == st.sym_addrs[key_sym])
        _guard(st, obligations, "wrap_klen", st.regs[3] == bv64(key_len))
        _mem_safe(st, obligations, "wrap_buf", st.regs[0], st.regs[1], False)
        _mem_safe(st, obligations, "wrap_out", st.regs[4], 8, True)
        clobber_caller_saved(st, "wrap")
        st.regs[0] = inner_rc

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return st.regs[0] == inner_rc

    return ProofSpec(
        name=fn_name, setup=setup, call_handler=call_handler, postcond=postcond
    )


# ===========================================================================
# Group 4: L1 JSON-RPC Block & Receipt Response Parsers
# ===========================================================================

def _spec_l1rpc_is_null() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regs[0] = bv64(BUF_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE) - st.regs[1]))

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        off = entry.regs[1]
        n = entry.regs[2]
        p = bv64(BUF_BASE) + off
        is_n = z3.And(
            n == bv64(4),
            load_le(entry.mem, p, 1) == z3.BitVecVal(ord("n"), 8),
            load_le(entry.mem, p + bv64(1), 1) == z3.BitVecVal(ord("u"), 8),
            load_le(entry.mem, p + bv64(2), 1) == z3.BitVecVal(ord("l"), 8),
            load_le(entry.mem, p + bv64(3), 1) == z3.BitVecVal(ord("l"), 8),
        )
        return z3.And(
            z3.Implies(is_n, st.regs[0] == bv64(1)),
            z3.Implies(z3.Not(is_n), st.regs[0] == bv64(0)),
        )

    return ProofSpec(name="mako_l1rpc_is_null", setup=setup, postcond=postcond)


def _spec_l1rpc_parse_fixed_quoted(
    fn_name: str, tok_len: int, inner_fn: str, out_sz: int
) -> ProofSpec:
    inner_rc = _fresh(f"{fn_name}_rc")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("tok", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), out_sz, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == inner_fn
        _guard(st, obligations, "fq_len", st.regs[1] == bv64(tok_len - 2))
        _mem_safe(st, obligations, "fq_src", st.regs[0], tok_len - 2, False)
        _mem_safe(st, obligations, "fq_out", st.regs[2], out_sz, True)
        clobber_caller_saved(st, "fq")
        st.regs[0] = inner_rc

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        q = z3.BitVecVal(ord('"'), 8)
        ok_q = z3.And(
            entry.regs[1] == bv64(tok_len),
            load_le(entry.mem, bv64(BUF_BASE), 1) == q,
            load_le(entry.mem, bv64(BUF_BASE + tok_len - 1), 1) == q,
        )
        return z3.And(
            z3.Implies(ok_q, st.regs[0] == inner_rc),
            z3.Implies(z3.Not(ok_q), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        )

    return ProofSpec(
        name=fn_name, setup=setup, call_handler=call_handler, postcond=postcond
    )


def _spec_l1rpc_parse_bytes_quoted() -> ProofSpec:
    dec_rc = _fresh("pby_rc")

    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("tok", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("dst", bv64(DATA_BASE), DATA_MAX_BYTES, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(DATA_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[3], bv64(DATA_MAX_BYTES)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        assert target == "mako_hex_decode"
        _mem_safe(st, obligations, "hd_dst", st.regs[0], z3.LShR(st.regs[2], 1), True)
        _mem_safe(st, obligations, "hd_src", st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, "hd")
        st.regs[0] = dec_rc

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        n = entry.regs[1]
        cap = entry.regs[3]
        hdr_ok = z3.And(
            z3.UGE(n, bv64(4)),
            load_le(entry.mem, bv64(BUF_BASE), 1) == z3.BitVecVal(ord('"'), 8),
            load_le(entry.mem, bv64(BUF_BASE) + n - bv64(1), 1) == z3.BitVecVal(ord('"'), 8),
            load_le(entry.mem, bv64(BUF_BASE + 1), 1) == z3.BitVecVal(ord("0"), 8),
            load_le(entry.mem, bv64(BUF_BASE + 2), 1) == z3.BitVecVal(ord("x"), 8),
            ((n - bv64(4)) & bv64(1)) == bv64(0),
        )
        byte_len = z3.LShR(n - bv64(4), 1)
        return z3.And(
            z3.Implies(z3.Not(hdr_ok), st.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(z3.And(hdr_ok, z3.UGT(byte_len, cap)), st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
            z3.Implies(z3.And(hdr_ok, z3.ULE(byte_len, cap)), st.regs[0] == dec_rc),
        )

    return ProofSpec(
        name="mako_l1rpc_parse_bytes_quoted",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _json_obj_get_handler(st: SymState, obligations: list) -> None:
    _mem_safe(st, obligations, "jg_buf", st.regs[0], st.regs[2], False)
    _mem_safe(st, obligations, "jg_key", st.regs[3], st.regs[4], False)
    _mem_safe(st, obligations, "jg_vo", st.regs[5], 8, True)
    _mem_safe(st, obligations, "jg_vl", st.regs[6], 8, True)
    total = st.regs[2]
    vo_p, vl_p = st.regs[5], st.regs[6]
    clobber_caller_saved(st, "jg")
    rc = _fresh("jg_rc")
    vo = _fresh("jg_vo")
    vl = _fresh("jg_vl")
    st.mem = st.mem.store(vo_p, vo, 8)
    st.mem = st.mem.store(vl_p, vl, 8)
    st.path_conds.append(
        z3.Implies(rc == bv64(0), z3.And(z3.ULE(vo, total), z3.ULE(vl, total - vo)))
    )
    st.regs[0] = rc


def _spec_l1rpc_parse_block_obj() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        _add_str_region(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), BINFO_SIZE, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_json_obj_get":
            _json_obj_get_handler(st, obligations)
        elif target == "mako_l1rpc_parse_b256_quoted":
            _mem_safe(st, obligations, "pb_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "pb_out", st.regs[2], 32, True)
            clobber_caller_saved(st, "pb")
            st.regs[0] = _fresh("pb_rc")
        elif target == "mako_oprpc_parse_hex_u64_quoted":
            _mem_safe(st, obligations, "ph_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "ph_out", st.regs[2], 8, True)
            clobber_caller_saved(st, "ph")
            st.regs[0] = _fresh("ph_rc")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID))

    return ProofSpec(
        name="mako_l1rpc_parse_block_obj",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l1rpc_parse_block_resp() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), BINFO_SIZE, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_rpc_parse_resp":
            _mem_safe(st, obligations, "rr_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "rr_out", st.regs[3], RPC_RESP_SIZE, True)
            total = st.regs[2]
            out_p = st.regs[3]
            clobber_caller_saved(st, "rr")
            rc = _fresh("rr_rc")
            roff = _fresh("rr_roff")
            rlen = _fresh("rr_rlen")
            rflg = _fresh("rr_flg")
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_OFF), roff, 8)
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_LEN), rlen, 8)
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_FLAGS), rflg, 8)
            st.path_conds.append(
                z3.Implies(
                    z3.And(rc == bv64(0), rflg == bv64(RPC_RESP_FLAG_OK)),
                    z3.And(z3.ULE(roff, total), z3.ULE(rlen, total - roff)),
                )
            )
            st.regs[0] = rc
        elif target == "mako_l1rpc_is_null":
            _mem_safe(st, obligations, "in_buf", st.regs[0] + st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "in")
            st.regs[0] = z3.If(_fresh("in_b") == bv64(0), bv64(0), bv64(1))
        elif target == "mako_l1rpc_parse_block_obj":
            _mem_safe(st, obligations, "pbo_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "pbo_out", st.regs[3], BINFO_SIZE, True)
            clobber_caller_saved(st, "pbo")
            rc = _fresh("pbo_rc")
            st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = rc
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(
            r == bv64(MAKO_OK), r == bv64(MAKO_ERR_NOT_FOUND), r == bv64(MAKO_ERR_INVALID)
        )

    return ProofSpec(
        name="mako_l1rpc_parse_block_resp",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l1rpc_parse_log_topics() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("log", bv64(OUT_BASE), LOG_SIZE, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_json_arr_init":
            _mem_safe(st, obligations, "ai_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "ai_cur", st.regs[3], 8, True)
            clobber_caller_saved(st, "ai")
            st.regs[0] = _fresh("ai_rc")
        elif target == "mako_json_arr_next":
            _mem_safe(st, obligations, "an_buf", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "an_cur", st.regs[2], 8, True)
            _mem_safe(st, obligations, "an_eo", st.regs[3], 8, True)
            _mem_safe(st, obligations, "an_el", st.regs[4], 8, True)
            total = st.regs[1]
            eo_p, el_p = st.regs[3], st.regs[4]
            clobber_caller_saved(st, "an")
            rc = _fresh("an_rc")
            eo = _fresh("an_eo")
            el = _fresh("an_el")
            st.mem = st.mem.store(eo_p, eo, 8)
            st.mem = st.mem.store(el_p, el, 8)
            st.path_conds.append(z3.Or(rc < bv64(0), rc == bv64(0), rc == bv64(1)))
            st.path_conds.append(
                z3.Implies(rc == bv64(1), z3.And(z3.ULE(eo, total), z3.ULE(el, total - eo)))
            )
            st.regs[0] = rc
        elif target == "mako_l1rpc_parse_b256_quoted":
            _mem_safe(st, obligations, "tp_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "tp_out", st.regs[2], 32, True)
            clobber_caller_saved(st, "tp")
            st.regs[0] = _fresh("tp_rc")
        else:
            raise AssertionError(target)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame_eq(entry, st, 80, (19, 20, 21, 22)),
            z3.ULE(st.regs[22], bv64(MAKO_L1RPC_MAX_TOPICS)),
            st.regs[19] == bv64(BUF_BASE),
            st.regs[20] == entry.regs[2],
            z3.ULE(st.regs[20], bv64(BUF_SIZE)),
            st.regs[21] == bv64(OUT_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_L1RPC_MAX_TOPICS) - st.regs[22]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.Or(st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID)),
            z3.Implies(
                st.regs[0] == bv64(MAKO_OK),
                z3.ULE(
                    load_le(st.mem, bv64(OUT_BASE + LOG_NUM_TOPICS), 8),
                    bv64(MAKO_L1RPC_MAX_TOPICS),
                ),
            ),
        )

    return ProofSpec(
        name="mako_l1rpc_parse_log_topics",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lplt_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(19)) + (22,),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_l1rpc_parse_log_obj() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        _add_str_region(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("log", bv64(OUT_BASE), LOG_SIZE, writable=True))
        st.regions.append(MemRegion("arena", bv64(AUX_BASE), RARN_SIZE, writable=True))
        st.regions.append(MemRegion("data", bv64(DATA_BASE), DATA_MAX_BYTES, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(OUT_BASE)
        st.regs[4] = bv64(AUX_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
        st.path_conds.append(load_le(st.mem, bv64(AUX_BASE + RARN_DATA_PTR), 8) == bv64(DATA_BASE))
        st.path_conds.append(
            z3.ULE(load_le(st.mem, bv64(AUX_BASE + RARN_DATA_CAP), 8), bv64(DATA_MAX_BYTES))
        )

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_bytes_zero":
            _mem_safe(st, obligations, "lz_dst", st.regs[0], st.regs[1], True)
            clobber_caller_saved(st, "lz")
        elif target == "mako_json_obj_get":
            _json_obj_get_handler(st, obligations)
        elif target == "mako_l1rpc_parse_addr_quoted":
            _mem_safe(st, obligations, "pa_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "pa_out", st.regs[2], 20, True)
            clobber_caller_saved(st, "pa")
            st.regs[0] = _fresh("pa_rc")
        elif target == "mako_l1rpc_parse_log_topics":
            _mem_safe(st, obligations, "pt_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "pt_out", st.regs[3], LOG_SIZE, True)
            clobber_caller_saved(st, "pt")
            st.regs[0] = _fresh("pt_rc")
        elif target == "mako_l1rpc_parse_bytes_quoted":
            _mem_safe(st, obligations, "pby_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "pby_dst", st.regs[2], st.regs[3], True)
            cap = st.regs[3]
            clobber_caller_saved(st, "pby")
            rc = _fresh("pby_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                    z3.ULE(rc, cap),
                )
            )
            st.regs[0] = rc
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS))

    return ProofSpec(
        name="mako_l1rpc_parse_log_obj",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l1rpc_parse_rcpt_logs() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("rcpt", bv64(OUT_BASE), RECEIPT_SIZE, writable=True))
        st.regions.append(MemRegion("arena", bv64(AUX_BASE), RARN_SIZE, writable=True))
        st.regions.append(MemRegion("logs", bv64(LOGS_BASE), LOGS_MAX_BYTES, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(OUT_BASE)
        st.regs[4] = bv64(AUX_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
        st.path_conds.append(load_le(st.mem, bv64(AUX_BASE + RARN_LOGS_PTR), 8) == bv64(LOGS_BASE))
        st.path_conds.append(
            z3.ULE(
                load_le(st.mem, bv64(AUX_BASE + RARN_LOGS_CAP), 8),
                bv64(MAKO_L1RPC_MAX_LOGS_PER_RCPT),
            )
        )

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_json_arr_init":
            _mem_safe(st, obligations, "ai_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "ai_cur", st.regs[3], 8, True)
            clobber_caller_saved(st, "ai")
            st.regs[0] = _fresh("ai_rc")
        elif target == "mako_json_arr_next":
            _mem_safe(st, obligations, "an_buf", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "an_cur", st.regs[2], 8, True)
            _mem_safe(st, obligations, "an_eo", st.regs[3], 8, True)
            _mem_safe(st, obligations, "an_el", st.regs[4], 8, True)
            total = st.regs[1]
            eo_p, el_p = st.regs[3], st.regs[4]
            clobber_caller_saved(st, "an")
            rc = _fresh("an_rc")
            eo = _fresh("an_eo")
            el = _fresh("an_el")
            st.mem = st.mem.store(eo_p, eo, 8)
            st.mem = st.mem.store(el_p, el, 8)
            st.path_conds.append(z3.Or(rc < bv64(0), rc == bv64(0), rc == bv64(1)))
            st.path_conds.append(
                z3.Implies(rc == bv64(1), z3.And(z3.ULE(eo, total), z3.ULE(el, total - eo)))
            )
            st.regs[0] = rc
        elif target == "mako_l1rpc_parse_log_obj":
            _mem_safe(st, obligations, "plo_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "plo_out", st.regs[3], LOG_SIZE, True)
            _mem_safe(st, obligations, "plo_arn", st.regs[4], RARN_SIZE, True)
            clobber_caller_saved(st, "plo")
            rc = _fresh("plo_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = rc
        else:
            raise AssertionError(target)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        used0 = load_le(entry.mem, bv64(AUX_BASE + RARN_LOGS_USED), 8)
        cap0 = load_le(entry.mem, bv64(AUX_BASE + RARN_LOGS_CAP), 8)
        cnt = st.regs[25]
        return z3.And(
            *_saved_frame_eq(entry, st, 112, (19, 20, 21, 22, 23, 24, 25, 26)),
            z3.ULE(used0, cap0),
            z3.ULE(cap0, bv64(MAKO_L1RPC_MAX_LOGS_PER_RCPT)),
            z3.ULE(cnt, bv64(MAKO_L1RPC_MAX_LOGS_PER_RCPT)),
            z3.ULE(cnt, st.regs[26]),
            st.regs[26] == cap0 - used0,
            st.regs[23] == bv64(LOGS_BASE) + used0 * bv64(LOG_SIZE),
            st.regs[24] == st.regs[23] + cnt * bv64(LOG_SIZE),
            st.regs[19] == bv64(BUF_BASE),
            st.regs[20] == entry.regs[2],
            z3.ULE(st.regs[20], bv64(BUF_SIZE)),
            st.regs[21] == bv64(OUT_BASE),
            st.regs[22] == bv64(AUX_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_L1RPC_MAX_LOGS_PER_RCPT) - st.regs[25]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS))

    return ProofSpec(
        name="mako_l1rpc_parse_rcpt_logs",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lprl_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(19)) + (24, 25),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_l1rpc_obj_hex_u64() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("key", bv64(AUX_BASE), 64, writable=False))
        st.regions.append(MemRegion("out", bv64(OUT_BASE), 8, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(AUX_BASE)
        st.regs[5] = bv64(OUT_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))
        st.path_conds.append(z3.ULE(st.regs[4], bv64(64)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_json_obj_get":
            _json_obj_get_handler(st, obligations)
        elif target == "mako_oprpc_parse_hex_u64_quoted":
            _mem_safe(st, obligations, "ph_tok", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "ph_out", st.regs[2], 8, True)
            clobber_caller_saved(st, "ph")
            st.regs[0] = _fresh("ph_rc")
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(
            r == bv64(MAKO_OK), r == bv64(MAKO_ERR_NOT_FOUND), r == bv64(MAKO_ERR_INVALID)
        )

    return ProofSpec(
        name="mako_l1rpc_obj_hex_u64",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l1rpc_parse_receipt_obj() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        _add_str_region(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("rcpt", bv64(OUT_BASE), RECEIPT_SIZE, writable=True))
        st.regions.append(MemRegion("arena", bv64(AUX_BASE), RARN_SIZE, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[3] = bv64(OUT_BASE)
        st.regs[4] = bv64(AUX_BASE)
        st.path_conds.append(z3.ULE(st.regs[2], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[1], st.regs[2]))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_bytes_zero":
            _mem_safe(st, obligations, "rz_dst", st.regs[0], st.regs[1], True)
            clobber_caller_saved(st, "rz")
        elif target == "mako_l1rpc_obj_hex_u64":
            _mem_safe(st, obligations, "oh_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "oh_key", st.regs[3], st.regs[4], False)
            _mem_safe(st, obligations, "oh_out", st.regs[5], 8, True)
            out_p = st.regs[5]
            clobber_caller_saved(st, "oh")
            st.mem = st.mem.store(out_p, _fresh("oh_v"), 8)
            rc = _fresh("oh_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_NOT_FOUND),
                    rc == bv64(MAKO_ERR_INVALID),
                )
            )
            st.regs[0] = rc
        elif target == "mako_json_obj_get":
            _json_obj_get_handler(st, obligations)
        elif target == "mako_l1rpc_parse_rcpt_logs":
            _mem_safe(st, obligations, "prl_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "prl_out", st.regs[3], RECEIPT_SIZE, True)
            _mem_safe(st, obligations, "prl_arn", st.regs[4], RARN_SIZE, True)
            clobber_caller_saved(st, "prl")
            rc = _fresh("prl_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = rc
        else:
            raise AssertionError(target)

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID), r == bv64(MAKO_ERR_BOUNDS))

    return ProofSpec(
        name="mako_l1rpc_parse_receipt_obj",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


def _spec_l1rpc_parse_receipts_resp() -> ProofSpec:
    def setup(st: SymState) -> None:
        _pin_stack(st)
        st.regions.append(MemRegion("buf", bv64(BUF_BASE), BUF_SIZE, writable=False))
        st.regions.append(MemRegion("rcpts", bv64(CACHE_BASE), RCPTS_MAX_BYTES, writable=True))
        st.regions.append(MemRegion("arena", bv64(AUX_BASE), RARN_SIZE, writable=True))
        st.regs[0] = bv64(BUF_BASE)
        st.regs[2] = bv64(CACHE_BASE)
        st.regs[4] = bv64(AUX_BASE)
        st.path_conds.append(z3.ULE(st.regs[1], bv64(BUF_SIZE)))
        st.path_conds.append(z3.ULE(st.regs[3], bv64(MAKO_L1RPC_MAX_RCPTS)))

    def call_handler(st: SymState, target: str, obligations: list) -> None:
        if target == "mako_rpc_parse_resp":
            _mem_safe(st, obligations, "rr_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "rr_out", st.regs[3], RPC_RESP_SIZE, True)
            total = st.regs[2]
            out_p = st.regs[3]
            clobber_caller_saved(st, "rr")
            rc = _fresh("rr_rc")
            roff = _fresh("rr_roff")
            rlen = _fresh("rr_rlen")
            rflg = _fresh("rr_flg")
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_OFF), roff, 8)
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_LEN), rlen, 8)
            st.mem = st.mem.store(out_p + bv64(RPC_RESP_FLAGS), rflg, 8)
            st.path_conds.append(
                z3.Implies(
                    z3.And(rc == bv64(0), rflg == bv64(RPC_RESP_FLAG_OK)),
                    z3.And(z3.ULE(roff, total), z3.ULE(rlen, total - roff)),
                )
            )
            st.regs[0] = rc
        elif target == "mako_l1rpc_is_null":
            _mem_safe(st, obligations, "in_buf", st.regs[0] + st.regs[1], st.regs[2], False)
            clobber_caller_saved(st, "in")
            st.regs[0] = z3.If(_fresh("in_b") == bv64(0), bv64(0), bv64(1))
        elif target == "mako_json_arr_init":
            _mem_safe(st, obligations, "ai_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "ai_cur", st.regs[3], 8, True)
            clobber_caller_saved(st, "ai")
            st.regs[0] = _fresh("ai_rc")
        elif target == "mako_json_arr_next":
            _mem_safe(st, obligations, "an_buf", st.regs[0], st.regs[1], False)
            _mem_safe(st, obligations, "an_cur", st.regs[2], 8, True)
            _mem_safe(st, obligations, "an_eo", st.regs[3], 8, True)
            _mem_safe(st, obligations, "an_el", st.regs[4], 8, True)
            total = st.regs[1]
            eo_p, el_p = st.regs[3], st.regs[4]
            clobber_caller_saved(st, "an")
            rc = _fresh("an_rc")
            eo = _fresh("an_eo")
            el = _fresh("an_el")
            st.mem = st.mem.store(eo_p, eo, 8)
            st.mem = st.mem.store(el_p, el, 8)
            st.path_conds.append(z3.Or(rc < bv64(0), rc == bv64(0), rc == bv64(1)))
            st.path_conds.append(
                z3.Implies(rc == bv64(1), z3.And(z3.ULE(eo, total), z3.ULE(el, total - eo)))
            )
            st.regs[0] = rc
        elif target == "mako_l1rpc_parse_receipt_obj":
            _mem_safe(st, obligations, "pro_buf", st.regs[0], st.regs[2], False)
            _mem_safe(st, obligations, "pro_out", st.regs[3], RECEIPT_SIZE, True)
            _mem_safe(st, obligations, "pro_arn", st.regs[4], RARN_SIZE, True)
            clobber_caller_saved(st, "pro")
            rc = _fresh("pro_rc")
            st.path_conds.append(
                z3.Or(
                    rc == bv64(MAKO_OK),
                    rc == bv64(MAKO_ERR_INVALID),
                    rc == bv64(MAKO_ERR_BOUNDS),
                )
            )
            st.regs[0] = rc
        else:
            raise AssertionError(target)

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        cnt = st.regs[24]
        return z3.And(
            *_saved_frame_eq(entry, st, 176, (19, 20, 21, 22, 23, 24, 25)),
            z3.ULE(cnt, bv64(MAKO_L1RPC_MAX_RCPTS)),
            z3.ULE(cnt, st.regs[22]),
            z3.ULE(st.regs[22], bv64(MAKO_L1RPC_MAX_RCPTS)),
            st.regs[22] == entry.regs[3],
            st.regs[21] == bv64(CACHE_BASE) + cnt * bv64(RECEIPT_SIZE),
            st.regs[19] == bv64(BUF_BASE),
            st.regs[20] == entry.regs[1],
            z3.ULE(st.regs[20], bv64(BUF_SIZE)),
            st.regs[23] == bv64(AUX_BASE),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(MAKO_L1RPC_MAX_RCPTS) - st.regs[24]

    def postcond(entry: SymState, st: SymState) -> z3.BoolRef:
        r = st.regs[0]
        return z3.Or(
            r == bv64(MAKO_ERR_INVALID),
            r == bv64(MAKO_ERR_NOT_FOUND),
            r == bv64(MAKO_ERR_BOUNDS),
            z3.ULE(r, entry.regs[3]),
        )

    return ProofSpec(
        name="mako_l1rpc_parse_receipts_resp",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lprr_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(19)) + (21, 24),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Register all 37 formal specs
# ---------------------------------------------------------------------------
for _spec in (
    # Group 1 (9)
    _spec_l1prov_err_kind(),
    _spec_l2prov_err_kind(),
    _spec_l1cache_init(),
    _spec_l1cache_find_hash(),
    _spec_l1cache_select_victim(),
    _spec_l1cache_get_by_hash(),
    _spec_l1cache_get_by_num(),
    _spec_l1cache_put(),
    _spec_l1cache_invalidate_from(),
    # Group 2 (8)
    _spec_l2cache_init(),
    _spec_l2cache_find_hash(),
    _spec_l2cache_select_victim(),
    _spec_l2cache_get_info_by_hash(),
    _spec_l2cache_get_info_by_num(),
    _spec_l2cache_get_syscfg_by_hash(),
    _spec_l2cache_put(),
    _spec_l2cache_invalidate_from(),
    # Group 3 (8)
    _spec_blobsel_init(),
    _spec_blobsel_pick_source(),
    _spec_blobsel_record_outcome(),
    _spec_blobsel_try_one(),
    _spec_blobsel_fetch_blobs(),
    _spec_beacon_parse_u64_data_field(),
    _spec_beacon_parse_wrapper("mako_beacon_parse_genesis", "mako_prv_k_genesis_time", 12),
    _spec_beacon_parse_wrapper("mako_beacon_parse_spec", "mako_prv_k_secs_per_slot", 16),
    # Group 4 (12)
    _spec_l1rpc_is_null(),
    _spec_l1rpc_parse_fixed_quoted(
        "mako_l1rpc_parse_b256_quoted", 68, "mako_fmt_parse_b256_0x", 32
    ),
    _spec_l1rpc_parse_fixed_quoted(
        "mako_l1rpc_parse_addr_quoted", 44, "mako_fmt_parse_addr_0x", 20
    ),
    _spec_l1rpc_parse_bytes_quoted(),
    _spec_l1rpc_parse_block_obj(),
    _spec_l1rpc_parse_block_resp(),
    _spec_l1rpc_parse_log_topics(),
    _spec_l1rpc_parse_log_obj(),
    _spec_l1rpc_parse_rcpt_logs(),
    _spec_l1rpc_obj_hex_u64(),
    _spec_l1rpc_parse_receipt_obj(),
    _spec_l1rpc_parse_receipts_resp(),
):
    register_spec(_spec)
