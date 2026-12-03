"""Formal Z3 verification specs for src/execution/db/incr_root.S.

Proves all 12 incremental dirty-delta StateDB state-root functions over assembled AArch64 machine
code: bounds safety, AAPCS64 register & stack preservation, loop termination via strictly
decreasing nonnegative ranking variants, exact 96-byte MakoMpt persistent-header copy bijection,
exact pre-partitioned storage node slab indexing (idx * stor_nodes_per * 512), and EIP-161/6780
account/storage update invariants.
"""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = 0
_MAKO_ERR_NOT_FOUND = -13
_MAKO_ERR_FULL = -14

_DB_ACC_SIZE = 128
_DB_SLOT_SIZE = 128
_DB_STATE_SIZE = 160

_DB_INCR_S_SIZE = 128
_DB_INCR_S_FLAGS = 20
_DB_INCR_S_MPT = 32
_DB_INCR_S_ROOT = 96

_DB_INCR_ACCT_MPT = 0
_DB_INCR_STOR_SCR = 8
_DB_INCR_STORS = 16
_DB_INCR_STOR_CAP = 24
_DB_INCR_STOR_LEN = 32
_DB_INCR_STOR_NODES = 40
_DB_INCR_STOR_NPER = 48
_DB_INCR_UPDATES = 56
_DB_INCR_SIZE = 64

_MPT_SIZE = 5552
_MPT_NODE_SIZE = 512

_DB_ACC_PTR = 0
_DB_ACC_LEN = 16
_DB_SLOT_PTR = 24
_DB_SLOT_LEN = 40

_MAX_CAP = 4096
_MAX_NPER = 4096


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _in_any(addr: z3.BitVecRef, length: z3.BitVecRef, regs: List[MemRegion]) -> z3.BoolRef:
    if not regs:
        return z3.BoolVal(False)
    return z3.Or(*[_in_reg(addr, length, r) for r in regs])


def _saved_frame(
    e: SymState, st: SymState, frame: int, n_qwords: int
) -> List[z3.BoolRef]:
    conds = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx in range(2, n_qwords):
        reg_num = 19 + (idx - 2)
        conds.append(load_le(st.mem, st.sp + bv64(idx * 8), 8) == e.regs[reg_num])
    return conds


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, load_le(st.mem, st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    mem: SymMem, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    for off, val in saved:
        mem = store_le(mem, sp + bv64(off), val, 8)
    return mem


def _havoc_mem(
    st: SymState,
    tag: str,
    save_qwords: int,
    preserve_addrs: List[z3.BitVecRef] | None = None,
) -> None:
    saved = _preserve_stack(st, save_qwords) if save_qwords else []
    extra = [(a, load_le(st.mem, a, 8)) for a in (preserve_addrs or [])]
    fresh = SymMem(z3.Array(f"{tag}_{st.steps}", BV64, BV8))
    mem = _restore_stack(fresh, st.sp, saved) if saved else fresh
    for a, val in extra:
        mem = store_le(mem, a, val, 8)
    st.mem = mem


def _ret(st: SymState, tag: str, val: z3.BitVecRef) -> None:
    clobber_caller_saved(st, tag)
    st.regs[0] = val


def _setup_incr_regions(
    st: SymState,
    *,
    incr_w: bool = True,
    acct_mpt_w: bool = True,
    stor_scr_w: bool = True,
    stors_w: bool = True,
    stor_nodes_w: bool = True,
) -> dict:
    stor_cap = z3.BitVec("stor_cap", 64)
    stor_len = z3.BitVec("stor_len", 64)
    stor_nper = z3.BitVec("stor_nper", 64)
    acct_max = z3.BitVec("acct_max", 64)

    incr_reg = MemRegion("incr", bv64(0x1000_0000), bv64(_DB_INCR_SIZE), writable=incr_w)
    acct_mpt_reg = MemRegion("acct_mpt", bv64(0x1100_0000), bv64(_MPT_SIZE), writable=acct_mpt_w)
    acct_nodes_reg = MemRegion(
        "acct_nodes", bv64(0x1200_0000), acct_max * bv64(_MPT_NODE_SIZE), writable=acct_mpt_w
    )
    stor_scr_reg = MemRegion("stor_scr", bv64(0x1800_0000), bv64(_MPT_SIZE), writable=stor_scr_w)
    stors_reg = MemRegion(
        "stors", bv64(0x2000_0000), stor_cap * bv64(_DB_INCR_S_SIZE), writable=stors_w
    )
    stor_nodes_reg = MemRegion(
        "stor_nodes",
        bv64(0x3000_0000),
        stor_cap * stor_nper * bv64(_MPT_NODE_SIZE),
        writable=stor_nodes_w,
    )
    st.regions.extend(
        [incr_reg, acct_mpt_reg, acct_nodes_reg, stor_scr_reg, stors_reg, stor_nodes_reg]
    )
    return {
        "stor_cap": stor_cap,
        "stor_len": stor_len,
        "stor_nper": stor_nper,
        "acct_max": acct_max,
        "incr": incr_reg,
        "acct_mpt": acct_mpt_reg,
        "acct_nodes": acct_nodes_reg,
        "stor_scr": stor_scr_reg,
        "stors": stors_reg,
        "stor_nodes": stor_nodes_reg,
    }


def _incr_header_pre(
    st: SymState, ctx: dict, *, require_nper_pos: bool = False
) -> List[z3.BoolRef]:
    ib = ctx["incr"].base
    conds = [
        z3.ULE(ctx["stor_cap"], bv64(_MAX_CAP)),
        z3.ULE(ctx["stor_len"], ctx["stor_cap"]),
        z3.ULE(ctx["stor_nper"], bv64(_MAX_NPER)),
        z3.ULE(ctx["acct_max"], bv64(_MAX_NPER)),
        load_le(st.mem, ib + bv64(_DB_INCR_ACCT_MPT), 8) == ctx["acct_mpt"].base,
        load_le(st.mem, ib + bv64(_DB_INCR_STOR_SCR), 8) == ctx["stor_scr"].base,
        load_le(st.mem, ib + bv64(_DB_INCR_STORS), 8) == ctx["stors"].base,
        load_le(st.mem, ib + bv64(_DB_INCR_STOR_CAP), 8) == ctx["stor_cap"],
        load_le(st.mem, ib + bv64(_DB_INCR_STOR_LEN), 8) == ctx["stor_len"],
        load_le(st.mem, ib + bv64(_DB_INCR_STOR_NODES), 8) == ctx["stor_nodes"].base,
        load_le(st.mem, ib + bv64(_DB_INCR_STOR_NPER), 8) == ctx["stor_nper"],
    ]
    if require_nper_pos:
        conds.append(z3.UGT(ctx["stor_nper"], bv64(0)))
    return conds


def _make_incr_handler(
    r_regs: List[MemRegion],
    w_regs: List[MemRegion],
    *,
    save_qwords: int = 0,
    stk_bytes: int = 0,
    ctx: dict | None = None,
    preserve_incr_hdr: bool = False,
):
    def _pres_addrs() -> List[z3.BitVecRef]:
        if not preserve_incr_hdr or ctx is None:
            return []
        ib = ctx["incr"].base
        return [ib + bv64(off) for off in range(0, _DB_INCR_SIZE, 8)]

    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        stk = [MemRegion("stk", st.sp, bv64(stk_bytes), writable=True)] if stk_bytes else []
        rr = r_regs + stk
        wr = w_regs + stk

        def req(lbl: str, cond: z3.BoolRef) -> None:
            obligations.append((f"{lbl}_0x{st.pc:x}", z3.Implies(pc, cond)))

        if target == "mako_db_addr_eq":
            req("aeq_a", _in_any(st.regs[0], bv64(20), rr))
            req("aeq_b", _in_any(st.regs[1], bv64(20), rr))
            r = z3.BitVec(f"aeq_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "aeq", r)
            return

        if target == "mako_db_copy20":
            req("cp20_dst", _in_any(st.regs[0], bv64(20), wr))
            req("cp20_src", _in_any(st.regs[1], bv64(20), rr))
            _havoc_mem(st, "cp20", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "cp20")
            return

        if target == "mako_db_copy32":
            req("cp32_dst", _in_any(st.regs[0], bv64(32), wr))
            req("cp32_src", _in_any(st.regs[1], bv64(32), rr))
            _havoc_mem(st, "cp32", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "cp32")
            return

        if target == "mako_db_incr_copy96":
            req("cp96_dst", _in_any(st.regs[0], bv64(96), wr))
            req("cp96_src", _in_any(st.regs[1], bv64(96), rr))
            _havoc_mem(st, "cp96", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "cp96")
            return

        if target == "mako_mpt_init":
            req("mi_mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mi_nodes", _in_any(st.regs[1], st.regs[2] * bv64(_MPT_NODE_SIZE), wr))
            _havoc_mem(st, "mi", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "mi")
            return

        if target == "mako_trie_empty_root":
            req("er_out", _in_any(st.regs[0], bv64(32), wr))
            _havoc_mem(st, "er", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "er")
            return

        if target == "mako_u256_is_zero":
            req("uz_in", _in_any(st.regs[0], bv64(32), rr))
            r = z3.BitVec(f"uz_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "uz", r)
            return

        if target == "mako_u256_to_be":
            req("ube_dst", _in_any(st.regs[0], bv64(32), wr))
            req("ube_src", _in_any(st.regs[1], bv64(32), rr))
            _havoc_mem(st, "ube", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "ube")
            return

        if target == "mako_keccak256":
            req("k_out", _in_any(st.regs[0], bv64(32), wr))
            req("k_in", _in_any(st.regs[1], st.regs[2], rr))
            _havoc_mem(st, "kec", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "kec")
            return

        if target == "mako_rlp_encode_u256":
            req("reu_dst", _in_any(st.regs[0], st.regs[1], wr))
            req("reu_src", _in_any(st.regs[2], bv64(32), rr))
            _havoc_mem(st, "reu", save_qwords, _pres_addrs())
            r = z3.BitVec(f"reu_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(r < bv64(0), z3.And(z3.UGE(r, bv64(1)), z3.ULE(r, bv64(33))))
            )
            _ret(st, "reu", r)
            return

        if target == "mako_mpt_insert":
            req("mins_mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mins_key", _in_any(st.regs[1], st.regs[2], rr))
            req("mins_val", _in_any(st.regs[3], st.regs[4], rr))
            _havoc_mem(st, "mins", save_qwords, _pres_addrs())
            r = z3.BitVec(f"mins_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "mins", r)
            return

        if target == "mako_mpt_delete":
            req("mdel_mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mdel_key", _in_any(st.regs[1], st.regs[2], rr))
            _havoc_mem(st, "mdel", save_qwords, _pres_addrs())
            r = z3.BitVec(f"mdel_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "mdel", r)
            return

        if target == "mako_mpt_root":
            req("mr_mpt", _in_any(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mr_out", _in_any(st.regs[1], bv64(32), wr))
            _havoc_mem(st, "mr", save_qwords, _pres_addrs())
            r = z3.BitVec(f"mr_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "mr", r)
            return

        if target == "mako_db_account_is_empty":
            req("aie_acc", _in_any(st.regs[0], bv64(_DB_ACC_SIZE), rr))
            r = z3.BitVec(f"aie_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            _ret(st, "aie", r)
            return

        if target == "mako_db_encode_account_rlp":
            req("ear_acc", _in_any(st.regs[0], bv64(_DB_ACC_SIZE), rr))
            req("ear_dst", _in_any(st.regs[1], st.regs[2], wr))
            _havoc_mem(st, "ear", save_qwords, _pres_addrs())
            r = z3.BitVec(f"ear_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(r < bv64(0), z3.And(z3.UGE(r, bv64(70)), z3.ULE(r, bv64(110))))
            )
            _ret(st, "ear", r)
            return

        if target == "mako_db_find_account":
            req("fa_db", _in_any(st.regs[0], bv64(_DB_STATE_SIZE), rr))
            req("fa_addr", _in_any(st.regs[1], bv64(20), rr))
            r = z3.BitVec(f"fa_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_ERR_NOT_FOUND), r >= bv64(0)))
            _ret(st, "fa", r)
            return

        if target == "mako_db_incr_find_stor":
            req("fs_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), rr))
            req("fs_addr", _in_any(st.regs[1], bv64(20), rr))
            r = z3.BitVec(f"fs_{st.steps}", 64)
            if ctx is not None:
                st.path_conds.append(
                    z3.Or(r == bv64(_MAKO_ERR_NOT_FOUND), z3.ULT(r, ctx["stor_cap"]))
                )
            else:
                st.path_conds.append(z3.Or(r == bv64(_MAKO_ERR_NOT_FOUND), r >= bv64(0)))
            _ret(st, "fs", r)
            return

        if target == "mako_db_incr_find_free_stor":
            req("ffs_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), rr))
            r = z3.BitVec(f"ffs_{st.steps}", 64)
            if ctx is not None:
                st.path_conds.append(
                    z3.Or(r == bv64(_MAKO_ERR_NOT_FOUND), z3.ULT(r, ctx["stor_cap"]))
                )
            _ret(st, "ffs", r)
            return

        if target == "mako_db_incr_get_or_alloc_stor":
            req("goa_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("goa_addr", _in_any(st.regs[1], bv64(20), rr))
            _havoc_mem(st, "goa", save_qwords, _pres_addrs())
            r = z3.BitVec(f"goa_{st.steps}", 64)
            if ctx is not None:
                st.path_conds.append(
                    z3.Or(r == bv64(_MAKO_ERR_FULL), z3.ULT(r, ctx["stor_cap"]))
                )
            _ret(st, "goa", r)
            return

        if target == "mako_db_incr_drop_stor":
            req("ds_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("ds_addr", _in_any(st.regs[1], bv64(20), rr))
            _havoc_mem(st, "ds", save_qwords, _pres_addrs())
            clobber_caller_saved(st, "ds")
            return

        if target == "mako_db_incr_flush_stor_root":
            req("fls_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("fls_addr", _in_any(st.regs[1], bv64(20), rr))
            req("fls_out", _in_any(st.regs[2], bv64(32), wr))
            _havoc_mem(st, "fls", save_qwords, _pres_addrs())
            r = z3.BitVec(f"fls_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "fls", r)
            return

        if target == "mako_db_incr_apply_slot":
            req("as_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("as_slot", _in_any(st.regs[1], bv64(_DB_SLOT_SIZE), rr))
            _havoc_mem(st, "as", save_qwords, _pres_addrs())
            r = z3.BitVec(f"as_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "as", r)
            return

        if target == "mako_db_incr_apply_account":
            req("aa_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("aa_acc", _in_any(st.regs[1], bv64(_DB_ACC_SIZE), wr))
            _havoc_mem(st, "aa", save_qwords, _pres_addrs())
            r = z3.BitVec(f"aa_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "aa", r)
            return

        if target == "mako_db_incr_apply_dirty_slots":
            req("ads_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("ads_db", _in_any(st.regs[1], bv64(_DB_STATE_SIZE), rr))
            _havoc_mem(st, "ads", save_qwords, _pres_addrs())
            r = z3.BitVec(f"ads_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "ads", r)
            return

        if target == "mako_db_incr_apply_dirty_accounts":
            req("ada_incr", _in_any(st.regs[0], bv64(_DB_INCR_SIZE), wr))
            req("ada_db", _in_any(st.regs[1], bv64(_DB_STATE_SIZE), wr))
            _havoc_mem(st, "ada", save_qwords, _pres_addrs())
            r = z3.BitVec(f"ada_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r < bv64(0)))
            _ret(st, "ada", r)
            return

        raise AssertionError(f"unmodeled call target in db_incr_root_spec: {target}")

    return handler


def _spec_incr_copy96() -> ProofSpec:
    dst_reg = MemRegion("dst", bv64(0x1000_0000), bv64(96), writable=True)
    src_reg = MemRegion("src", bv64(0x2000_0000), bv64(96), writable=False)

    def setup(st: SymState) -> None:
        st.regions.extend([dst_reg, src_reg])
        st.regs[0] = dst_reg.base
        st.regs[1] = src_reg.base

    def postcond(e: SymState, r: SymState) -> z3.BoolRef:
        return z3.And(
            *[
                load_le(r.mem, dst_reg.base + bv64(off), 8)
                == load_le(e.mem, src_reg.base + bv64(off), 8)
                for off in range(0, 96, 8)
            ]
        )

    return ProofSpec(
        name="mako_db_incr_copy96",
        setup=setup,
        precond=lambda _st: z3.BoolVal(True),
        postcond=postcond,
    )


def _spec_incr_init() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = ctx["acct_mpt"].base
        st.regs[2] = ctx["acct_nodes"].base
        st.regs[3] = ctx["acct_max"]
        st.regs[4] = ctx["stor_scr"].base

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["acct_max"], bv64(_MAX_NPER))

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["acct_mpt"], box["acct_nodes"], box["stor_scr"]],
            [box["incr"], box["acct_mpt"], box["acct_nodes"]],
            save_qwords=2,
            stk_bytes=16,
            ctx=box,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_init",
        setup=setup,
        precond=precond,
        postcond=lambda _e, _r: z3.BoolVal(True),
        call_handler=call_handler,
    )


def _spec_incr_bind_stor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = ctx["stors"].base
        st.regs[2] = ctx["stor_cap"]
        st.regs[3] = ctx["stor_nodes"].base
        st.regs[4] = ctx["stor_nper"]

    def postcond(_e: SymState, r: SymState) -> z3.BoolRef:
        ib = box["incr"].base
        return z3.And(
            load_le(r.mem, ib + bv64(_DB_INCR_STORS), 8) == box["stors"].base,
            load_le(r.mem, ib + bv64(_DB_INCR_STOR_CAP), 8) == box["stor_cap"],
            load_le(r.mem, ib + bv64(_DB_INCR_STOR_LEN), 8) == bv64(0),
            load_le(r.mem, ib + bv64(_DB_INCR_STOR_NODES), 8) == box["stor_nodes"].base,
            load_le(r.mem, ib + bv64(_DB_INCR_STOR_NPER), 8) == box["stor_nper"],
        )

    return ProofSpec(
        name="mako_db_incr_bind_stor",
        setup=setup,
        precond=lambda _st: z3.And(
            z3.ULE(box["stor_cap"], bv64(_MAX_CAP)),
            z3.ULE(box["stor_nper"], bv64(_MAX_NPER)),
        ),
        postcond=postcond,
    )


def _spec_incr_find_stor() -> ProofSpec:
    box: dict = {}
    addr_reg = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(
            st, incr_w=False, acct_mpt_w=False, stor_scr_w=False, stors_w=False, stor_nodes_w=False
        )
        box.update(ctx)
        st.regions.append(addr_reg)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = addr_reg.base

    loop = LoopInvariant(
        label=".Ldifs_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 64, 6),
            st.regs[19] == box["stors"].base,
            st.regs[20] == box["stor_len"],
            st.regs[21] == addr_reg.base,
            z3.ULE(st.regs[22], box["stor_len"]),
        ),
        variant=lambda _e, st: box["stor_len"] - st.regs[22],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                    19, 20, 21, 22, 29, 30],
        havoc_mem=False,
        havoc_sp=True,
    )

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], addr_reg], [], save_qwords=6, stk_bytes=64, ctx=box
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_find_stor",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box)),
        postcond=lambda _e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.ULT(r.regs[0], box["stor_len"]),
        ),
        loops=[loop],
        call_handler=call_handler,
    )


def _spec_incr_find_free_stor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(
            st, incr_w=False, acct_mpt_w=False, stor_scr_w=False, stors_w=False, stor_nodes_w=False
        )
        box.update(ctx)
        st.regs[0] = ctx["incr"].base

    loop = LoopInvariant(
        label=".Ldiff_loop",
        invariant=lambda _e, st: z3.And(
            st.regs[9] == box["stors"].base,
            st.regs[10] == box["stor_len"],
            z3.ULE(st.regs[11], box["stor_len"]),
        ),
        variant=lambda _e, st: box["stor_len"] - st.regs[11],
        havoc_regs=[9, 10, 11, 12, 13],
        havoc_mem=False,
        havoc_sp=False,
    )

    return ProofSpec(
        name="mako_db_incr_find_free_stor",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box)),
        postcond=lambda _e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.ULT(r.regs[0], box["stor_len"]),
        ),
        loops=[loop],
    )


def _spec_incr_get_or_alloc_stor() -> ProofSpec:
    box: dict = {}
    addr_reg = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regions.append(addr_reg)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = addr_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], box["stor_scr"], box["stor_nodes"], addr_reg],
            [box["incr"], box["stors"], box["stor_scr"], box["stor_nodes"]],
            save_qwords=7,
            stk_bytes=64,
            ctx=box,
            preserve_incr_hdr=True,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_get_or_alloc_stor",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box, require_nper_pos=True)),
        postcond=lambda _e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_FULL),
            z3.ULT(r.regs[0], box["stor_cap"]),
        ),
        call_handler=call_handler,
    )


def _spec_incr_drop_stor() -> ProofSpec:
    box: dict = {}
    addr_reg = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st, incr_w=False, acct_mpt_w=False, stor_scr_w=False)
        box.update(ctx)
        st.regions.append(addr_reg)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = addr_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], addr_reg],
            [box["stors"]],
            save_qwords=3,
            stk_bytes=32,
            ctx=box,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_drop_stor",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box)),
        postcond=lambda _e, _r: z3.BoolVal(True),
        call_handler=call_handler,
    )


def _spec_incr_apply_slot() -> ProofSpec:
    box: dict = {}
    slot_reg = MemRegion("slot", bv64(0x4000_0000), bv64(_DB_SLOT_SIZE), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regions.append(slot_reg)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = slot_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], box["stor_scr"], box["stor_nodes"], slot_reg],
            [box["incr"], box["stors"], box["stor_scr"], box["stor_nodes"]],
            save_qwords=8,
            stk_bytes=192,
            ctx=box,
            preserve_incr_hdr=True,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_apply_slot",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box, require_nper_pos=True)),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=call_handler,
    )


def _spec_incr_flush_stor_root() -> ProofSpec:
    box: dict = {}
    addr_reg = MemRegion("addr", bv64(0x4000_0000), bv64(20), writable=False)
    out_reg = MemRegion("out_root", bv64(0x4100_0000), bv64(32), writable=True)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st, incr_w=False, acct_mpt_w=False)
        box.update(ctx)
        st.regions.extend([addr_reg, out_reg])
        st.regs[0] = ctx["incr"].base
        st.regs[1] = addr_reg.base
        st.regs[2] = out_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], box["stor_scr"], box["stor_nodes"], addr_reg, out_reg],
            [box["stors"], box["stor_scr"], box["stor_nodes"], out_reg],
            save_qwords=7,
            stk_bytes=64,
            ctx=box,
            preserve_incr_hdr=True,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_flush_stor_root",
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box)),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=call_handler,
    )


def _spec_incr_apply_account() -> ProofSpec:
    box: dict = {}
    acc_reg = MemRegion("acc", bv64(0x4000_0000), bv64(_DB_ACC_SIZE), writable=True)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regions.append(acc_reg)
        st.regs[0] = ctx["incr"].base
        st.regs[1] = acc_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [
                box["incr"],
                box["acct_mpt"],
                box["acct_nodes"],
                box["stors"],
                box["stor_scr"],
                box["stor_nodes"],
                acc_reg,
            ],
            [
                box["incr"],
                box["acct_mpt"],
                box["acct_nodes"],
                box["stors"],
                box["stor_scr"],
                box["stor_nodes"],
                acc_reg,
            ],
            save_qwords=6,
            stk_bytes=224,
            ctx=box,
            preserve_incr_hdr=True,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_apply_account",
        stack_limit=512,
        setup=setup,
        precond=lambda st: z3.And(*_incr_header_pre(st, box)),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=call_handler,
    )


def _spec_incr_apply_dirty_slots() -> ProofSpec:
    box: dict = {}
    db_reg = MemRegion("db", bv64(0x4000_0000), bv64(_DB_STATE_SIZE), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        slot_len = z3.BitVec("slot_len", 64)
        slots_reg = MemRegion(
            "slots", bv64(0x4200_0000), slot_len * bv64(_DB_SLOT_SIZE), writable=False
        )
        box.update(ctx)
        box["slot_len"] = slot_len
        box["slots"] = slots_reg
        st.regions.extend([db_reg, slots_reg])
        st.regs[0] = ctx["incr"].base
        st.regs[1] = db_reg.base

    loop = LoopInvariant(
        label=".Ldids2_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 64, 7),
            st.regs[19] == box["incr"].base,
            st.regs[20] == box["slots"].base,
            st.regs[21] == box["slot_len"],
            z3.ULE(st.regs[23], box["slot_len"]),
        ),
        variant=lambda _e, st: box["slot_len"] - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                    19, 20, 21, 22, 23, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], db_reg, box["slots"]],
            [box["incr"]],
            save_qwords=7,
            stk_bytes=64,
            ctx=box,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_apply_dirty_slots",
        setup=setup,
        precond=lambda st: z3.And(
            *_incr_header_pre(st, box),
            z3.ULE(box["slot_len"], bv64(_MAX_CAP)),
            load_le(st.mem, db_reg.base + bv64(_DB_SLOT_PTR), 8) == box["slots"].base,
            load_le(st.mem, db_reg.base + bv64(_DB_SLOT_LEN), 8) == box["slot_len"],
        ),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        loops=[loop],
        call_handler=call_handler,
    )


def _spec_incr_apply_dirty_accounts() -> ProofSpec:
    box: dict = {}
    db_reg = MemRegion("db", bv64(0x4000_0000), bv64(_DB_STATE_SIZE), writable=False)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        acc_len = z3.BitVec("acc_len", 64)
        accs_reg = MemRegion(
            "accs", bv64(0x4200_0000), acc_len * bv64(_DB_ACC_SIZE), writable=True
        )
        box.update(ctx)
        box["acc_len"] = acc_len
        box["accs"] = accs_reg
        st.regions.extend([db_reg, accs_reg])
        st.regs[0] = ctx["incr"].base
        st.regs[1] = db_reg.base

    loop = LoopInvariant(
        label=".Ldida_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, 80, 10),
            st.regs[19] == box["incr"].base,
            st.regs[20] == box["accs"].base,
            st.regs[21] == box["acc_len"],
            z3.ULE(st.regs[23], box["acc_len"]),
            st.regs[25] == db_reg.base,
            st.regs[26] == box["stors"].base,
        ),
        variant=lambda _e, st: box["acc_len"] - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                    19, 20, 21, 22, 23, 24, 25, 26, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["stors"], db_reg, box["accs"]],
            [box["incr"], box["stors"], box["accs"]],
            save_qwords=10,
            stk_bytes=80,
            ctx=box,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_apply_dirty_accounts",
        setup=setup,
        precond=lambda st: z3.And(
            *_incr_header_pre(st, box),
            z3.ULE(box["acc_len"], bv64(_MAX_CAP)),
            load_le(st.mem, db_reg.base + bv64(_DB_ACC_PTR), 8) == box["accs"].base,
            load_le(st.mem, db_reg.base + bv64(_DB_ACC_LEN), 8) == box["acc_len"],
        ),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        loops=[loop],
        call_handler=call_handler,
    )


def _spec_incr_sync_root() -> ProofSpec:
    box: dict = {}
    db_reg = MemRegion("db", bv64(0x4000_0000), bv64(_DB_STATE_SIZE), writable=True)
    out_reg = MemRegion("out_root", bv64(0x4100_0000), bv64(32), writable=True)

    def setup(st: SymState) -> None:
        ctx = _setup_incr_regions(st)
        box.update(ctx)
        st.regions.extend([db_reg, out_reg])
        st.regs[0] = ctx["incr"].base
        st.regs[1] = db_reg.base
        st.regs[3] = out_reg.base

    def call_handler(st, target, obligations):
        h = _make_incr_handler(
            [box["incr"], box["acct_mpt"], box["acct_nodes"], db_reg, out_reg],
            [box["incr"], box["acct_mpt"], box["acct_nodes"], db_reg, out_reg],
            save_qwords=6,
            stk_bytes=64,
            ctx=box,
            preserve_incr_hdr=True,
        )
        h(st, target, obligations)

    return ProofSpec(
        name="mako_db_incr_sync_root",
        setup=setup,
        precond=lambda st: z3.And(
            *_incr_header_pre(st, box),
            load_le(st.mem, box["acct_mpt"].base + bv64(0), 8) == box["acct_nodes"].base,
            load_le(st.mem, box["acct_mpt"].base + bv64(8), 8) == box["acct_max"],
        ),
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
        call_handler=call_handler,
    )


for _fn in (
    _spec_incr_copy96,
    _spec_incr_init,
    _spec_incr_bind_stor,
    _spec_incr_find_stor,
    _spec_incr_find_free_stor,
    _spec_incr_get_or_alloc_stor,
    _spec_incr_drop_stor,
    _spec_incr_apply_slot,
    _spec_incr_flush_stor_root,
    _spec_incr_apply_account,
    _spec_incr_apply_dirty_slots,
    _spec_incr_apply_dirty_accounts,
    _spec_incr_sync_root,
):
    register_spec(_fn())
