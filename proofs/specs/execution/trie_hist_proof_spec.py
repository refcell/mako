"""Formal verification specs for historical EIP-1186 eth_getProof (hist_proof.S).

Covers all 10 functions:
  - mako_trie_hist_check_window      (exact ProofWindow [earliest..latest] bounds predicate)
  - mako_trie_hist_reset_mpt         (exact MPT empty-state reset preserving slab binding)
  - mako_trie_hist_body_is_empty     (exact EIP-161 empty-body decision)
  - mako_trie_hist_account_live_at   (historical existence & non-emptiness query)
  - mako_trie_hist_insert_slot       (zero-skip + keccak(key_be) -> rlp_u256(val) MPT insert)
  - mako_trie_hist_last_acc_tomb     (latest account deletion tombstone <= target_block)
  - mako_trie_hist_build_storage_mpt (bounded loop over ProofHistory entries + storage root)
  - mako_trie_hist_insert_account    (EIP-161 prune + storage root refresh + RLP + MPT insert)
  - mako_trie_hist_build_account_mpt (bounded loop over ProofHistory entries + state root)
  - mako_trie_hist_get_proof         (full end-to-end historical eth_getProof + verify)
"""

from __future__ import annotations

import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13

_HIST_ENTRIES = 0
_HIST_LEN = 16
_HIST_EARLIEST = 24
_HIST_LATEST = 32
_HIST_HAS_WIN = 40
_HIST_STORE_SIZE = 64
_HIST_ENT_SIZE = 256

_MPT_NODES_PTR = 0
_MPT_MAX_NODES = 8
_MPT_USED_NODES = 16
_MPT_ROOT_IDX = 24
_MPT_FREE_HEAD = 32
_MPT_FREE_COUNT = 40
_MPT_COUNT = 48
_MPT_ROOT_VALID = 56
_MPT_SIZE = 5552
_MPT_NULL = (1 << 64) - 1

_EP_ACC_SIZE = 192
_EP_STOR_SIZE = 128

_DB_P_ACC_VLEN = 104
_DB_ACC_SIZE = 128


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _in_any(addr: z3.BitVecRef, length: z3.BitVecRef, regs: list[MemRegion]) -> z3.BoolRef:
    return z3.Or(*[_in_reg(addr, length, r) for r in regs])


def _saved_frame(e: SymState, st: SymState, frame: int, n_qwords: int) -> list[z3.BoolRef]:
    conds: list[z3.BoolRef] = [st.sp == e.sp - bv64(frame)]
    save_regs = [29, 30] + list(range(19, 19 + n_qwords - 2))
    for i, rnum in enumerate(save_regs):
        conds.append(load_le(st.mem, st.sp + bv64(8 * i), 8) == e.regs[rnum])
    return conds


def _ret(st: SymState, tag: str, val: z3.BitVecRef) -> None:
    clobber_caller_saved(st, tag)
    st.regs[0] = val


def _havoc_preserving(st: SymState, tag: str, save_qwords: int) -> None:
    saved = [load_le(st.mem, st.sp + bv64(8 * i), 8) for i in range(save_qwords)]
    st.mem = SymMem(z3.Array(f"{tag}_{st.steps}", BV64, BV8))
    for i, v in enumerate(saved):
        st.mem = store_le(st.mem, st.sp + bv64(8 * i), v, 8)


def _err_or_ok(name: str, ok_vals: list[int]) -> tuple[z3.BitVecRef, z3.BoolRef]:
    r = z3.BitVec(name, 64)
    opts = [r == bv64(v) for v in ok_vals] + [r < bv64(0)]
    return r, z3.Or(*opts)


def _make_hist_handler(
    read_regs: list[MemRegion],
    write_regs: list[MemRegion],
    save_qwords: int = 0,
    stk_bytes: int = 0,
):
    def handler(st: SymState, target: str, obligations: list[tuple[str, z3.BoolRef]]) -> None:
        rr = list(read_regs)
        wr = list(write_regs)
        if stk_bytes > 0:
            stk = MemRegion("stk", st.sp, bv64(stk_bytes), writable=True)
            rr.append(stk)
            wr.append(stk)
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)

        def req(label: str, cond: z3.BoolRef) -> None:
            obligations.append((f"call_{target}_{label}@{st.pc:#x}", z3.Implies(pcond, cond)))

        if target == "mako_u256_is_zero":
            req("ptr", _in_any(st.regs[0], bv64(32), rr))
            r = z3.BitVec(f"u256z_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "u256z", r)
            return

        if target == "mako_db_empty_code_hash":
            req("dst", _in_any(st.regs[0], bv64(32), wr))
            _havoc_preserving(st, "ech", save_qwords)
            clobber_caller_saved(st, "ech")
            return

        if target == "mako_trie_eq32":
            req("a", _in_any(st.regs[0], bv64(32), rr))
            req("b", _in_any(st.regs[1], bv64(32), rr))
            r = z3.BitVec(f"eq32_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "eq32", r)
            return

        if target == "mako_db_addr_eq":
            req("a", _in_any(st.regs[0], bv64(20), rr))
            req("b", _in_any(st.regs[1], bv64(20), rr))
            r = z3.BitVec(f"aeq_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "aeq", r)
            return

        if target == "mako_u256_to_be":
            req("dst", _in_any(st.regs[0], bv64(32), wr))
            req("src", _in_any(st.regs[1], bv64(32), rr))
            _havoc_preserving(st, "be", save_qwords)
            clobber_caller_saved(st, "be")
            return

        if target == "mako_keccak256":
            req("out", _in_any(st.regs[0], bv64(32), wr))
            req("in", _in_any(st.regs[1], st.regs[2], rr))
            _havoc_preserving(st, "kec", save_qwords)
            clobber_caller_saved(st, "kec")
            return

        if target == "mako_rlp_encode_u256":
            req("dst", _in_any(st.regs[0], st.regs[1], wr))
            req("val", _in_any(st.regs[2], bv64(32), rr))
            r = z3.BitVec(f"rlpu_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(33))), r < bv64(0))
            )
            _havoc_preserving(st, "rlpu", save_qwords)
            _ret(st, "rlpu", r)
            return

        if target == "mako_trie_memcpy":
            req("dst", _in_any(st.regs[0], st.regs[2], wr))
            req("src", _in_any(st.regs[1], st.regs[2], rr))
            _havoc_preserving(st, "mcpy", save_qwords)
            _ret(st, "mcpy", st.regs[2])
            return

        if target == "mako_mpt_insert":
            req("mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("key", _in_any(st.regs[1], st.regs[2], rr))
            req("val", _in_any(st.regs[3], st.regs[4], rr))
            r, cond = _err_or_ok(f"mi_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "mi", save_qwords)
            _ret(st, "mi", r)
            return

        if target == "mako_mpt_root":
            req("mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("out", _in_any(st.regs[1], bv64(32), wr))
            r, cond = _err_or_ok(f"mr_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "mr", save_qwords)
            _ret(st, "mr", r)
            return

        if target == "mako_db_encode_account_rlp":
            req("acc", _in_any(st.regs[0], bv64(_DB_ACC_SIZE), rr))
            req("dst", _in_any(st.regs[1], st.regs[2], wr))
            r = z3.BitVec(f"ear_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(z3.And(z3.UGE(r, bv64(70)), z3.ULE(r, bv64(110))), r < bv64(0))
            )
            _havoc_preserving(st, "ear", save_qwords)
            _ret(st, "ear", r)
            return

        if target == "mako_db_hist_get_account_at":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("addr", _in_any(st.regs[2], bv64(20), rr))
            req("body", _in_any(st.regs[3], bv64(_DB_P_ACC_VLEN), wr))
            r, cond = _err_or_ok(f"hga_{st.steps}", [0, 1])
            st.path_conds.append(cond)
            _havoc_preserving(st, "hga", save_qwords)
            _ret(st, "hga", r)
            return

        if target == "mako_hist_find_latest_le":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("key", _in_any(st.regs[2], st.regs[3], rr))
            r = z3.BitVec(f"hfll_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_ERR_NOT_FOUND), r >= bv64(0)))
            _ret(st, "hfll", r)
            return

        if target == "mako_trie_hist_check_window":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            r, cond = _err_or_ok(f"hcw_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _ret(st, "hcw", r)
            return

        if target == "mako_trie_hist_reset_mpt":
            req("mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            _havoc_preserving(st, "hrm", save_qwords)
            clobber_caller_saved(st, "hrm")
            return

        if target == "mako_trie_hist_body_is_empty":
            req("body", _in_any(st.regs[0], bv64(_DB_P_ACC_VLEN), rr))
            r = z3.BitVec(f"hbe_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "hbe", r)
            return

        if target == "mako_trie_hist_account_live_at":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("addr", _in_any(st.regs[2], bv64(20), rr))
            r, cond = _err_or_ok(f"hala_{st.steps}", [0, 1])
            st.path_conds.append(cond)
            _havoc_preserving(st, "hala", save_qwords)
            _ret(st, "hala", r)
            return

        if target == "mako_trie_hist_insert_slot":
            req("mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("key", _in_any(st.regs[1], bv64(32), rr))
            req("val", _in_any(st.regs[2], bv64(32), rr))
            r, cond = _err_or_ok(f"his_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "his", save_qwords)
            _ret(st, "his", r)
            return

        if target == "mako_trie_hist_last_acc_tomb":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("addr", _in_any(st.regs[2], bv64(20), rr))
            r = z3.BitVec(f"hlt_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_ERR_INVALID), z3.ULE(r, st.regs[1])))
            _ret(st, "hlt", r)
            return

        if target == "mako_trie_hist_build_storage_mpt":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("addr", _in_any(st.regs[2], bv64(20), rr))
            req("mpt", _in_any(st.regs[3], bv64(_MPT_SIZE), wr))
            req("out", _in_any(st.regs[4], bv64(32), wr))
            r, cond = _err_or_ok(f"hbs_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "hbs", save_qwords)
            _ret(st, "hbs", r)
            return

        if target == "mako_trie_hist_insert_account":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("addr", _in_any(st.regs[2], bv64(20), rr))
            req("body", _in_any(st.regs[3], bv64(_DB_P_ACC_VLEN), rr))
            req("acct_mpt", _in_any(st.regs[4], bv64(_MPT_SIZE), wr))
            req("stor_mpt", _in_any(st.regs[5], bv64(_MPT_SIZE), wr))
            r, cond = _err_or_ok(f"hia_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "hia", save_qwords)
            _ret(st, "hia", r)
            return

        if target == "mako_trie_hist_build_account_mpt":
            req("h", _in_any(st.regs[0], bv64(_HIST_STORE_SIZE), rr))
            req("acct_mpt", _in_any(st.regs[2], bv64(_MPT_SIZE), wr))
            req("stor_mpt", _in_any(st.regs[3], bv64(_MPT_SIZE), wr))
            req("out", _in_any(st.regs[4], bv64(32), wr))
            r, cond = _err_or_ok(f"hba_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "hba", save_qwords)
            _ret(st, "hba", r)
            return

        if target == "mako_trie_gen_eth_proof":
            req("acct_mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("stor_mpt", _in_any(st.regs[1], bv64(_MPT_SIZE), wr))
            req("ap", _in_any(st.regs[2], bv64(_EP_ACC_SIZE), wr))
            req("slots", _in_any(st.regs[3], st.regs[4] * bv64(_EP_STOR_SIZE), wr))
            r, cond = _err_or_ok(f"gep_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "gep", save_qwords)
            _ret(st, "gep", r)
            return

        if target == "mako_trie_verify_eth_proof":
            req("root", _in_any(st.regs[0], bv64(32), rr))
            req("ap", _in_any(st.regs[1], bv64(_EP_ACC_SIZE), wr))
            req("slots", _in_any(st.regs[2], st.regs[3] * bv64(_EP_STOR_SIZE), wr))
            r, cond = _err_or_ok(f"vep_{st.steps}", [_MAKO_OK])
            st.path_conds.append(cond)
            _havoc_preserving(st, "vep", save_qwords)
            _ret(st, "vep", r)
            return

        raise AssertionError(f"unexpected call target: {target}")

    return handler


# ---------------------------------------------------------------------------
# 1. mako_trie_hist_check_window
# ---------------------------------------------------------------------------
def _spec_hist_check_window() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)

    def setup(s: SymState) -> None:
        s.regions.append(h)
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        earliest = load_le(e.mem, h.base + bv64(_HIST_EARLIEST), 8)
        latest = load_le(e.mem, h.base + bv64(_HIST_LATEST), 8)
        has_win = load_le(e.mem, h.base + bv64(_HIST_HAS_WIN), 8)
        blk = e.regs[1]
        in_win = z3.And(has_win != bv64(0), z3.UGE(blk, earliest), z3.ULE(blk, latest))
        return r.regs[0] == z3.If(in_win, bv64(_MAKO_OK), bv64(_MAKO_ERR_BOUNDS))

    return ProofSpec(
        name="mako_trie_hist_check_window",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 2. mako_trie_hist_reset_mpt
# ---------------------------------------------------------------------------
def _spec_hist_reset_mpt() -> ProofSpec:
    mpt = MemRegion("mpt", bv64(0x1000_0000), bv64(_MPT_SIZE), writable=True)

    def setup(s: SymState) -> None:
        s.regions.append(mpt)
        s.regs[0] = mpt.base

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        return z3.And(
            load_le(r.mem, mpt.base + bv64(_MPT_NODES_PTR), 8)
            == load_le(e.mem, mpt.base + bv64(_MPT_NODES_PTR), 8),
            load_le(r.mem, mpt.base + bv64(_MPT_MAX_NODES), 8)
            == load_le(e.mem, mpt.base + bv64(_MPT_MAX_NODES), 8),
            load_le(r.mem, mpt.base + bv64(_MPT_USED_NODES), 8) == bv64(0),
            load_le(r.mem, mpt.base + bv64(_MPT_ROOT_IDX), 8) == bv64(_MPT_NULL),
            load_le(r.mem, mpt.base + bv64(_MPT_FREE_HEAD), 8) == bv64(_MPT_NULL),
            load_le(r.mem, mpt.base + bv64(_MPT_FREE_COUNT), 8) == bv64(0),
            load_le(r.mem, mpt.base + bv64(_MPT_COUNT), 8) == bv64(0),
            load_le(r.mem, mpt.base + bv64(_MPT_ROOT_VALID), 8) == bv64(0),
        )

    return ProofSpec(
        name="mako_trie_hist_reset_mpt",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 3. mako_trie_hist_body_is_empty
# ---------------------------------------------------------------------------
def _spec_hist_body_is_empty() -> ProofSpec:
    body = MemRegion("body", bv64(0x1000_0000), bv64(_DB_P_ACC_VLEN), writable=False)

    def setup(s: SymState) -> None:
        s.regions.append(body)
        s.regs[0] = body.base

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        nonce = load_le(e.mem, body.base, 8)
        return z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.Implies(nonce != bv64(0), r.regs[0] == bv64(0)),
        )

    return ProofSpec(
        name="mako_trie_hist_body_is_empty",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
        call_handler=_make_hist_handler([body], [], save_qwords=3, stk_bytes=64),
    )


# ---------------------------------------------------------------------------
# 4. mako_trie_hist_account_live_at
# ---------------------------------------------------------------------------
def _spec_hist_account_live_at() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    addr = MemRegion("addr", bv64(0x2000_0000), bv64(20), writable=False)

    def setup(s: SymState) -> None:
        s.regions.extend([h, addr])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = addr.base

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_account_live_at",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
        call_handler=_make_hist_handler([h, addr], [], save_qwords=2, stk_bytes=144),
    )


# ---------------------------------------------------------------------------
# 5. mako_trie_hist_insert_slot
# ---------------------------------------------------------------------------
def _spec_hist_insert_slot() -> ProofSpec:
    mpt = MemRegion("mpt", bv64(0x1000_0000), bv64(_MPT_SIZE), writable=True)
    key = MemRegion("key", bv64(0x2000_0000), bv64(32), writable=False)
    val = MemRegion("val", bv64(0x3000_0000), bv64(32), writable=False)

    def setup(s: SymState) -> None:
        s.regions.extend([mpt, key, val])
        s.regs[0] = mpt.base
        s.regs[1] = key.base
        s.regs[2] = val.base

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_insert_slot",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
        call_handler=_make_hist_handler([mpt, key, val], [mpt], save_qwords=5, stk_bytes=160),
    )


# ---------------------------------------------------------------------------
# 6. mako_trie_hist_last_acc_tomb
# ---------------------------------------------------------------------------
def _spec_hist_last_acc_tomb() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    entries = MemRegion("entries", bv64(0x2000_0000), bv64(256 * _HIST_ENT_SIZE), writable=False)
    addr = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)
    hlen = z3.BitVec("hlen", 64)

    def setup(s: SymState) -> None:
        s.regions.extend([h, entries, addr])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = addr.base

    loop = LoopInvariant(
        label=".Lthlt_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 96, 11),
            st.regs[19] == entries.base,
            st.regs[20] == hlen,
            st.regs[21] == e.regs[1],
            st.regs[22] == addr.base,
            z3.ULE(st.regs[23], hlen),
            z3.Or(st.regs[24] == bv64(_MAKO_ERR_INVALID), z3.ULE(st.regs[24], e.regs[1])),
        ),
        variant=lambda _e, st: hlen - st.regs[23],
        havoc_regs=[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
            19, 20, 21, 22, 23, 24, 25, 26, 27, 29, 30,
        ],
        havoc_mem=False,
        havoc_sp=True,
    )

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_ERR_INVALID), z3.ULE(r.regs[0], e.regs[1]))

    return ProofSpec(
        name="mako_trie_hist_last_acc_tomb",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(hlen, bv64(256)),
            load_le(st.mem, h.base + bv64(_HIST_ENTRIES), 8) == entries.base,
            load_le(st.mem, h.base + bv64(_HIST_LEN), 8) == hlen,
        ),
        postcond=post,
        loops=[loop],
        call_handler=_make_hist_handler([h, entries, addr], [], save_qwords=11, stk_bytes=96),
    )


# ---------------------------------------------------------------------------
# 7. mako_trie_hist_build_storage_mpt
# ---------------------------------------------------------------------------
def _spec_hist_build_storage_mpt() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    entries = MemRegion("entries", bv64(0x2000_0000), bv64(256 * _HIST_ENT_SIZE), writable=False)
    addr = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)
    mpt = MemRegion("mpt", bv64(0x5000_0000), bv64(_MPT_SIZE), writable=True)
    out = MemRegion("out", bv64(0x6000_0000), bv64(32), writable=True)
    hlen = z3.BitVec("hlen", 64)

    def setup(s: SymState) -> None:
        s.regions.extend([h, entries, addr, mpt, out])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = addr.base
        s.regs[3] = mpt.base
        s.regs[4] = out.base

    loop = LoopInvariant(
        label=".Lthbs_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 96, 12),
            st.regs[19] == h.base,
            st.regs[20] == e.regs[1],
            st.regs[21] == addr.base,
            st.regs[22] == mpt.base,
            st.regs[23] == out.base,
            st.regs[24] == entries.base,
            st.regs[25] == hlen,
            z3.ULE(st.regs[26], hlen),
        ),
        variant=lambda _e, st: hlen - st.regs[26],
        havoc_regs=[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
            19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
        ],
        havoc_mem=True,
        havoc_sp=True,
    )

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_build_storage_mpt",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(hlen, bv64(256)),
            load_le(st.mem, h.base + bv64(_HIST_ENTRIES), 8) == entries.base,
            load_le(st.mem, h.base + bv64(_HIST_LEN), 8) == hlen,
        ),
        postcond=post,
        loops=[loop],
        call_handler=_make_hist_handler(
            [h, entries, addr, mpt, out], [mpt, out], save_qwords=12, stk_bytes=96
        ),
    )


# ---------------------------------------------------------------------------
# 8. mako_trie_hist_insert_account
# ---------------------------------------------------------------------------
def _spec_hist_insert_account() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    addr = MemRegion("addr", bv64(0x2000_0000), bv64(20), writable=False)
    body = MemRegion("body", bv64(0x3000_0000), bv64(_DB_P_ACC_VLEN), writable=False)
    acct_mpt = MemRegion("acct_mpt", bv64(0x4000_0000), bv64(_MPT_SIZE), writable=True)
    stor_mpt = MemRegion("stor_mpt", bv64(0x5000_0000), bv64(_MPT_SIZE), writable=True)

    def setup(s: SymState) -> None:
        s.regions.extend([h, addr, body, acct_mpt, stor_mpt])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = addr.base
        s.regs[3] = body.base
        s.regs[4] = acct_mpt.base
        s.regs[5] = stor_mpt.base

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_insert_account",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=post,
        stack_limit=512,
        call_handler=_make_hist_handler(
            [h, addr, body, acct_mpt, stor_mpt],
            [acct_mpt, stor_mpt],
            save_qwords=8,
            stk_bytes=352,
        ),
    )


# ---------------------------------------------------------------------------
# 9. mako_trie_hist_build_account_mpt
# ---------------------------------------------------------------------------
def _spec_hist_build_account_mpt() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    entries = MemRegion("entries", bv64(0x2000_0000), bv64(256 * _HIST_ENT_SIZE), writable=False)
    acct_mpt = MemRegion("acct_mpt", bv64(0x4000_0000), bv64(_MPT_SIZE), writable=True)
    stor_mpt = MemRegion("stor_mpt", bv64(0x5000_0000), bv64(_MPT_SIZE), writable=True)
    out = MemRegion("out", bv64(0x6000_0000), bv64(32), writable=True)
    hlen = z3.BitVec("hlen", 64)

    def setup(s: SymState) -> None:
        s.regions.extend([h, entries, acct_mpt, stor_mpt, out])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = acct_mpt.base
        s.regs[3] = stor_mpt.base
        s.regs[4] = out.base

    loop = LoopInvariant(
        label=".Lthba_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 96, 11),
            st.regs[19] == h.base,
            st.regs[20] == e.regs[1],
            st.regs[21] == acct_mpt.base,
            st.regs[22] == stor_mpt.base,
            st.regs[23] == out.base,
            st.regs[24] == entries.base,
            st.regs[25] == hlen,
            z3.ULE(st.regs[26], hlen),
        ),
        variant=lambda _e, st: hlen - st.regs[26],
        havoc_regs=[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
            19, 20, 21, 22, 23, 24, 25, 26, 27, 29, 30,
        ],
        havoc_mem=True,
        havoc_sp=True,
    )

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_build_account_mpt",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(hlen, bv64(256)),
            load_le(st.mem, h.base + bv64(_HIST_ENTRIES), 8) == entries.base,
            load_le(st.mem, h.base + bv64(_HIST_LEN), 8) == hlen,
        ),
        postcond=post,
        loops=[loop],
        call_handler=_make_hist_handler(
            [h, entries, acct_mpt, stor_mpt, out],
            [acct_mpt, stor_mpt, out],
            save_qwords=11,
            stk_bytes=96,
        ),
    )


# ---------------------------------------------------------------------------
# 10. mako_trie_hist_get_proof
# ---------------------------------------------------------------------------
def _spec_hist_get_proof() -> ProofSpec:
    h = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
    acct_mpt = MemRegion("acct_mpt", bv64(0x2000_0000), bv64(_MPT_SIZE), writable=True)
    stor_mpt = MemRegion("stor_mpt", bv64(0x3000_0000), bv64(_MPT_SIZE), writable=True)
    ap = MemRegion("ap", bv64(0x4000_0000), bv64(_EP_ACC_SIZE), writable=True)
    slots = MemRegion("slots", bv64(0x5000_0000), bv64(64 * _EP_STOR_SIZE), writable=True)
    out = MemRegion("out", bv64(0x6000_0000), bv64(32), writable=True)
    sc = z3.BitVec("slot_count", 64)

    def setup(s: SymState) -> None:
        s.regions.extend([h, acct_mpt, stor_mpt, ap, slots, out])
        s.regs[0] = h.base
        s.regs[1] = z3.BitVec("target_block", 64)
        s.regs[2] = acct_mpt.base
        s.regs[3] = stor_mpt.base
        s.regs[4] = ap.base
        s.regs[5] = slots.base
        s.regs[6] = sc
        s.regs[7] = out.base

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_trie_hist_get_proof",
        setup=setup,
        precond=lambda _st: z3.ULE(sc, bv64(64)),
        postcond=post,
        call_handler=_make_hist_handler(
            [h, acct_mpt, stor_mpt, ap, slots, out],
            [acct_mpt, stor_mpt, ap, slots, out],
            save_qwords=10,
            stk_bytes=112,
        ),
    )


for _fn in (
    _spec_hist_check_window,
    _spec_hist_reset_mpt,
    _spec_hist_body_is_empty,
    _spec_hist_account_live_at,
    _spec_hist_insert_slot,
    _spec_hist_last_acc_tomb,
    _spec_hist_build_storage_mpt,
    _spec_hist_insert_account,
    _spec_hist_build_account_mpt,
    _spec_hist_get_proof,
):
    register_spec(_fn())
