"""100% formal machine-code proofs for src/execution/evm/journal.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

EVM_STATE_SIZE = 128
EVM_AE_SIZE = 128
EVM_SE_SIZE = 128
EVM_JE_SIZE = 64
EVM_SSTORE_INFO_SIZE = 72

EVM_ST_ACCTS_PTR = 0
EVM_ST_ACCTS_LEN = 8
EVM_ST_SLOTS_PTR = 24
EVM_ST_SLOTS_LEN = 32
EVM_ST_TRANS_PTR = 48
EVM_ST_TRANS_LEN = 56
EVM_ST_JRN_PTR = 72
EVM_ST_JRN_LEN = 80
EVM_ST_JRN_CAP = 88

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _setup_st_rw(st: SymState) -> None:
    st.regions.append(MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True))


# --- 1..8. Leaf helpers (u256_copy, state_init, bind_journal, checkpoint,
#           undo_acct, undo_slot, acct_set_warm, slot_read_and_warm, slot_commit) ---

register_spec(ProofSpec(
    name="mako_evm_u256_copy",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ]),
    precond=lambda st: z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)),
    ),
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
))

register_spec(ProofSpec(
    name="mako_evm_state_init",
    setup=_setup_st_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_ACCTS_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_SLOTS_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_TRANS_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_JRN_LEN), 8) == bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_bind_journal",
    setup=_setup_st_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_JRN_PTR), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_JRN_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(EVM_ST_JRN_CAP), 8) == e.regs[2],
    ),
))

register_spec(ProofSpec(
    name="mako_evm_journal_checkpoint",
    setup=lambda st: st.regions.append(
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False)
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem, e.regs[0] + bv64(EVM_ST_JRN_LEN), 8),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_journal_undo_acct",
    setup=lambda st: st.regions.extend([
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True),
        MemRegion("je", st.regs[1], bv64(EVM_JE_SIZE), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_AE_SIZE), st.regs[1], bv64(EVM_JE_SIZE)),
))

register_spec(ProofSpec(
    name="mako_evm_journal_undo_slot",
    setup=lambda st: st.regions.extend([
        MemRegion("se", st.regs[0], bv64(EVM_SE_SIZE), writable=True),
        MemRegion("je", st.regs[1], bv64(EVM_JE_SIZE), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_SE_SIZE), st.regs[1], bv64(EVM_JE_SIZE)),
))

register_spec(ProofSpec(
    name="mako_evm_acct_set_warm",
    setup=lambda st: st.regions.append(
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_slot_read_and_warm",
    setup=lambda st: st.regions.extend([
        MemRegion("se", st.regs[0], bv64(EVM_SE_SIZE), writable=True),
        MemRegion("val_out", st.regs[1], bv64(32), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_SE_SIZE), st.regs[1], bv64(32)),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_evm_slot_commit",
    setup=lambda st: st.regions.extend([
        MemRegion("se", st.regs[0], bv64(EVM_SE_SIZE), writable=True),
        MemRegion("new_v", st.regs[1], bv64(32), writable=False),
        MemRegion("info_out", st.regs[2], bv64(EVM_SSTORE_INFO_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(EVM_SE_SIZE), st.regs[1], bv64(32)),
        _disjoint(st.regs[0], bv64(EVM_SE_SIZE), st.regs[2], bv64(EVM_SSTORE_INFO_SIZE)),
        _disjoint(st.regs[1], bv64(32), st.regs[2], bv64(EVM_SSTORE_INFO_SIZE)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- Minimal single-table setup helpers ---

def _setup_one_table(
    st: SymState, off_ptr: int, shift: int, tag: str,
    extras: Tuple[Tuple[int, int, bool], ...] = (),
) -> None:
    s = st.regs[0]
    tp = z3.BitVec(f"{tag}_ptr", 64)
    tl = z3.BitVec(f"{tag}_len", 64)
    tc = z3.BitVec(f"{tag}_cap", 64)
    st.sym_addrs.update({"tp": tp, "tl": tl, "tc": tc})
    st.mem = (
        st.mem.store(s + bv64(off_ptr), tp, 8)
        .store(s + bv64(off_ptr + 8), tl, 8)
        .store(s + bv64(off_ptr + 16), tc, 8)
    )
    st.regions.append(MemRegion("st", s, bv64(EVM_STATE_SIZE), writable=True))
    st.regions.append(MemRegion(tag, tp, tc << bv64(shift), writable=True))
    for r_idx, sz, w in extras:
        st.regions.append(MemRegion(f"arg{r_idx}", st.regs[r_idx], bv64(sz), writable=w))


def _pre_one_table(
    st: SymState, shift: int, extra_disj: Tuple[Tuple[int, int], ...] = (),
) -> z3.BoolRef:
    s = st.regs[0]
    tp, tl, tc = st.sym_addrs["tp"], st.sym_addrs["tl"], st.sym_addrs["tc"]
    tbytes = tc << bv64(shift)
    conds = [
        z3.ULE(tl, tc),
        z3.ULE(tc, bv64(1 << 20)),
        _disjoint(s, bv64(EVM_STATE_SIZE), tp, tbytes),
    ]
    for r_idx, sz in extra_disj:
        conds.append(_disjoint(s, bv64(EVM_STATE_SIZE), st.regs[r_idx], bv64(sz)))
        conds.append(_disjoint(tp, tbytes, st.regs[r_idx], bv64(sz)))
    return z3.And(*conds)


# --- journal_push, journal_push_u64 ---

register_spec(ProofSpec(
    name="mako_evm_journal_push",
    setup=lambda st: _setup_one_table(st, EVM_ST_JRN_PTR, 6, "jrn", ((3, 32, False),)),
    precond=lambda st: _pre_one_table(st, 6, ((3, 32),)),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_journal_push_u64",
    setup=lambda st: _setup_one_table(st, EVM_ST_JRN_PTR, 6, "jrn"),
    precond=lambda st: _pre_one_table(st, 6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))


# --- Shared call handler ---

def _jrn_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_evm_journal_undo_acct", "mako_evm_journal_undo_slot"):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"ju_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_JE_SIZE, False, obligations, f"ju_j_0x{st.pc:x}")
        clobber_caller_saved(st, f"ju_{st.steps}")
        return
    if target == "mako_evm_journal_undo_one":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"juo_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_JE_SIZE, False, obligations, f"juo_j_0x{st.pc:x}")
        clobber_caller_saved(st, f"juo_{st.steps}")
        return
    if target in ("mako_evm_journal_push", "mako_evm_journal_push_u64"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"jp_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"jp_{st.steps}")
        ret = z3.BitVec(f"jp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.regs[0] = ret
        return
    if target == "mako_evm_u256_copy":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"uc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"uc_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"uc_{st.steps}")
        return
    if target == "mako_evm_acct_set_warm":
        check_mem_access(st, st.regs[0], EVM_AE_SIZE, True, obligations, f"asw_0x{st.pc:x}")
        clobber_caller_saved(st, f"asw_{st.steps}")
        return
    if target == "mako_evm_slot_read_and_warm":
        check_mem_access(st, st.regs[0], EVM_SE_SIZE, True, obligations, f"srw_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"srw_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"srw_{st.steps}")
        c = z3.BitVec(f"srw_c_{st.steps}", 64)
        st.path_conds.append(z3.Or(c == bv64(0), c == bv64(1)))
        st.regs[0] = c
        return
    if target == "mako_evm_slot_commit":
        check_mem_access(st, st.regs[0], EVM_SE_SIZE, True, obligations, f"sc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sc_v_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[2], EVM_SSTORE_INFO_SIZE, True, obligations, f"sc_i_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"sc_{st.steps}")
        c = z3.BitVec(f"sc_c_{st.steps}", 64)
        st.path_conds.append(z3.Or(c == bv64(0), c == bv64(1)))
        st.regs[0] = c
        return
    if target == "mako_addr_eq":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"aeq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"aeq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"aeq_{st.steps}")
        b = z3.BitVec(f"aeq_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ueq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ueq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ueq_{st.steps}")
        b = z3.BitVec(f"ueq_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target in ("mako_bytes_zero", "mako_bytes_copy"):
        clobber_caller_saved(st, f"bop_{st.steps}")
        return
    if target in (
        "mako_evm_state_find_acct",
        "mako_evm_state_find_slot",
        "mako_evm_state_find_trans",
    ):
        clobber_caller_saved(st, f"fnd_{st.steps}")
        idx = z3.BitVec(f"fnd_i_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(idx == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(idx, st.sym_addrs["tl"]))
        )
        st.regs[0] = idx
        return
    if target in ("mako_evm_state_get_acct", "mako_evm_state_get_slot"):
        out = st.regs[2] if target.endswith("acct") else st.regs[3]
        check_mem_access(st, out, 8, True, obligations, f"get_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"get_{st.steps}")
        ret = z3.BitVec(f"get_r_{st.steps}", 64)
        idx = z3.BitVec(f"get_i_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.path_conds.append(z3.Implies(ret == bv64(MAKO_OK), z3.ULT(idx, st.sym_addrs["tc"])))
        st.mem = st.mem.store(out, idx, 8)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


# --- journal_undo_one & journal_revert ---

def _setup_undo_one(st: SymState) -> None:
    s = st.regs[0]
    ap, al = z3.BitVec("u_ap", 64), z3.BitVec("u_al", 64)
    sp_, sl = z3.BitVec("u_sp", 64), z3.BitVec("u_sl", 64)
    tp, tl = z3.BitVec("u_tp", 64), z3.BitVec("u_tl", 64)
    st.sym_addrs.update({"al": al, "sl": sl, "tl": tl})
    st.mem = (
        st.mem.store(s + bv64(EVM_ST_ACCTS_PTR), ap, 8)
        .store(s + bv64(EVM_ST_ACCTS_LEN), al, 8)
        .store(s + bv64(EVM_ST_SLOTS_PTR), sp_, 8)
        .store(s + bv64(EVM_ST_SLOTS_LEN), sl, 8)
        .store(s + bv64(EVM_ST_TRANS_PTR), tp, 8)
        .store(s + bv64(EVM_ST_TRANS_LEN), tl, 8)
    )
    st.regions.extend([
        MemRegion("st", s, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("je", st.regs[1], bv64(EVM_JE_SIZE), writable=False),
        MemRegion("accts", ap, al << bv64(7), writable=True),
        MemRegion("slots", sp_, sl << bv64(7), writable=True),
        MemRegion("trans", tp, tl << bv64(7), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_journal_undo_one",
    setup=_setup_undo_one,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["al"], bv64(1 << 20)),
        z3.ULE(st.sym_addrs["sl"], bv64(1 << 20)),
        z3.ULE(st.sym_addrs["tl"], bv64(1 << 20)),
    ),
    call_handler=_jrn_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_journal_revert",
    setup=lambda st: _setup_one_table(st, EVM_ST_JRN_PTR, 6, "jrn"),
    precond=lambda st: _pre_one_table(st, 6),
    call_handler=_jrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Ljr_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.UGE(st.regs[21], e.regs[1]),
                z3.ULE(st.regs[21], e.sym_addrs["tl"]),
                load_le(st.mem, e.regs[0] + bv64(EVM_ST_JRN_PTR), 8) == e.sym_addrs["tp"],
            ),
            variant=lambda e, st: st.regs[21] - e.regs[1],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# --- find_acct, find_slot, find_trans ---

register_spec(ProofSpec(
    name="mako_evm_state_find_acct",
    setup=lambda st: _setup_one_table(st, EVM_ST_ACCTS_PTR, 7, "accts", ((1, 20, False),)),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfa_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.sym_addrs["tp"],
                st.regs[20] == e.sym_addrs["tl"],
                st.regs[21] == e.regs[1],
                z3.ULE(st.regs[22], e.sym_addrs["tl"]),
            ),
            variant=lambda e, st: e.sym_addrs["tl"] - st.regs[22],
            havoc_regs=(0, 1, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.ULT(r.regs[0], e.sym_addrs["tl"]),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_find_slot",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_SLOTS_PTR, 7, "slots", ((1, 20, False), (2, 32, False))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfs_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.sym_addrs["tp"],
                st.regs[20] == e.sym_addrs["tl"],
                st.regs[21] == e.regs[1],
                st.regs[22] == e.regs[2],
                z3.ULE(st.regs[23], e.sym_addrs["tl"]),
            ),
            variant=lambda e, st: e.sym_addrs["tl"] - st.regs[23],
            havoc_regs=(0, 1, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.ULT(r.regs[0], e.sym_addrs["tl"]),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_find_trans",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_TRANS_PTR, 7, "trans", ((1, 20, False), (2, 32, False))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    loops=(
        LoopInvariant(
            label=".Lft_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.sym_addrs["tp"],
                st.regs[20] == e.sym_addrs["tl"],
                st.regs[21] == e.regs[1],
                st.regs[22] == e.regs[2],
                z3.ULE(st.regs[23], e.sym_addrs["tl"]),
            ),
            variant=lambda e, st: e.sym_addrs["tl"] - st.regs[23],
            havoc_regs=(0, 1, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        z3.ULT(r.regs[0], e.sym_addrs["tl"]),
    ),
))


# --- get_acct, warm_acct, get_slot, sload, sstore, tload, tstore ---

register_spec(ProofSpec(
    name="mako_evm_state_get_acct",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_ACCTS_PTR, 7, "accts", ((1, 20, False), (2, 8, True))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_state_warm_acct",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_ACCTS_PTR, 7, "accts", ((1, 20, False), (2, 8, True))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_state_get_slot",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_SLOTS_PTR, 7, "slots", ((1, 20, False), (2, 32, False), (3, 8, True))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_state_sload",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_SLOTS_PTR, 7, "slots",
        ((1, 20, False), (2, 32, False), (3, 32, True), (4, 8, True)),
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_state_sstore",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_SLOTS_PTR, 7, "slots",
        ((1, 20, False), (2, 32, False), (3, 32, False), (4, EVM_SSTORE_INFO_SIZE, True)),
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_evm_state_tload",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_TRANS_PTR, 7, "trans", ((1, 20, False), (2, 32, False), (3, 32, True))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(MAKO_OK),
))

register_spec(ProofSpec(
    name="mako_evm_state_tstore",
    setup=lambda st: _setup_one_table(
        st, EVM_ST_TRANS_PTR, 7, "trans", ((1, 20, False), (2, 32, False), (3, 32, False))
    ),
    precond=lambda st: _pre_one_table(st, 7),
    call_handler=_jrn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))
