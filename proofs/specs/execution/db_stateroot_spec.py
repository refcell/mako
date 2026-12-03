"""100% formal machine-code proofs for src/execution/db/stateroot.S (Ethereum state root)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_DB_SIZE = bv64(160)
_MPT_SIZE = bv64(5552)
_MAX_CAP = bv64(65536)


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, st.mem.load(st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    m_base: z3.ArrayRef, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    sm = SymMem(m_base)
    for off, val in saved:
        sm = sm.store(sp + bv64(off), val, 8)
    return sm


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        eqs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == e.regs[rnum])
    return eqs


# ---------------------------------------------------------------------------
# 1. mako_db_account_is_empty (EIP-161)
# ---------------------------------------------------------------------------
def _aie_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    if target == "mako_u256_is_zero":
        obligations.append((
            f"aie_z_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(st.regs[0], bv64(32), st.regions[0])),
        ))
        clobber_caller_saved(st, f"aiez_{st.steps}")
        res = z3.BitVec(f"aiez_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_db_empty_code_hash":
        obligations.append((
            f"aie_eh_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
            )),
        ))
        saved = _preserve_stack(st, 4)
        st.mem = _restore_stack(z3.Array(f"aieeh_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"aieeh_{st.steps}")
        return
    if target == "mako_trie_eq32":
        obligations.append((
            f"aie_eq_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[0]),
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + bv64(32), st.stack_top),
            )),
        ))
        clobber_caller_saved(st, f"aieeq_{st.steps}")
        res = z3.BitVec(f"aieeq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_db_account_is_empty")


register_spec(ProofSpec(
    name="mako_db_account_is_empty",
    setup=lambda st: st.regions.append(MemRegion("acc", st.regs[0], bv64(128), writable=False)),
    call_handler=_aie_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# ---------------------------------------------------------------------------
# 2. mako_db_encode_account_rlp (exact 70..110 bytes canonical account RLP)
# ---------------------------------------------------------------------------
def _ear_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 8)
    if target == "mako_rlp_encode_u64":
        obligations.append((
            f"ear_u64_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + st.regs[1], st.stack_top),
                z3.UGE(st.regs[1], bv64(9)),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"earu64_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"earu64_{st.steps}")
        res = z3.BitVec(f"earu64_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(9))))
        st.regs[0] = res
        return
    if target == "mako_rlp_encode_u256":
        obligations.append((
            f"ear_u256_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + st.regs[1], st.stack_top),
                z3.UGE(st.regs[1], bv64(33)),
                _in_reg(st.regs[2], bv64(32), st.regions[0]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"earu256_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"earu256_{st.steps}")
        res = z3.BitVec(f"earu256_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(33))))
        st.regs[0] = res
        return
    if target == "mako_db_copy32":
        obligations.append((
            f"ear_c32_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
                _in_reg(st.regs[1], bv64(32), st.regions[0]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"earc32_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"earc32_{st.steps}")
        return
    if target == "mako_trie_memcpy":
        obligations.append((
            f"ear_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], st.regs[2], st.regions[1]),
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + st.regs[2], st.stack_top),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"earcpy_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"earcpy_{st.steps}")
        st.regs[0] = st.regs[2]
        return
    raise AssertionError(f"unexpected call {target} in mako_db_encode_account_rlp")


register_spec(ProofSpec(
    name="mako_db_encode_account_rlp",
    stack_limit=320,
    setup=lambda st: st.regions.extend([
        MemRegion("acc", st.regs[0], bv64(128), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(128), st.regs[1], st.regs[2]),
    call_handler=_ear_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-4),
        z3.And(z3.UGE(r.regs[0], bv64(70)), z3.ULE(r.regs[0], bv64(110))),
    ),
))


# ---------------------------------------------------------------------------
# 3. mako_db_insert_storage_slot & 4. mako_db_compute_storage_root
# ---------------------------------------------------------------------------
def _iss_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 4)
    if target == "mako_u256_is_zero":
        obligations.append((
            f"iss_z_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(st.regs[0], bv64(32), st.regions[1])),
        ))
        clobber_caller_saved(st, f"issz_{st.steps}")
        res = z3.BitVec(f"issz_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_u256_to_be":
        obligations.append((
            f"iss_be_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
                _in_reg(st.regs[1], bv64(32), st.regions[1]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"issbe_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"issbe_{st.steps}")
        return
    if target == "mako_keccak256":
        obligations.append((
            f"iss_k_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + bv64(32), st.stack_top),
                st.regs[2] == bv64(32),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"issk_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"issk_{st.steps}")
        return
    if target == "mako_rlp_encode_u256":
        obligations.append((
            f"iss_rlp_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + st.regs[1], st.stack_top),
                z3.UGE(st.regs[1], bv64(33)),
                _in_reg(st.regs[2], bv64(32), st.regions[1]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"issr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"issr_{st.steps}")
        res = z3.BitVec(f"issr_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(33))))
        st.regs[0] = res
        return
    if target == "mako_mpt_insert":
        obligations.append((
            f"iss_ins_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                z3.UGE(st.regs[1], stack_lo), st.regs[2] == bv64(32),
                z3.UGE(st.regs[3], stack_lo), z3.ULE(st.regs[4], bv64(33)),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"issi_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"issi_{st.steps}")
        res = z3.BitVec(f"issi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_db_insert_storage_slot")


register_spec(ProofSpec(
    name="mako_db_insert_storage_slot",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("stor_mpt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("slot", st.regs[1], bv64(128), writable=False),
    ]),
    call_handler=_iss_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4), r.regs[0] == bv64(-14),
    ),
))


def _setup_csr(st: SymState) -> None:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("slots", sp, sc << 7, writable=False),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("out_root", st.regs[2], bv64(32), writable=True),
        MemRegion("stor_mpt", st.regs[3], _MPT_SIZE, writable=True),
        MemRegion("stor_nodes", st.regs[4], st.regs[5] << 9, writable=True),
    ])


def _csr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    saved = _preserve_stack(st, 10)
    if target == "mako_mpt_init":
        obligations.append((
            f"csr_init_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[4].base, st.regs[1] == st.regions[5].base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"csri_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"csri_{st.steps}")
        return
    if target == "mako_db_addr_eq":
        obligations.append((
            f"csr_eq_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(20), st.regions[1]),
                st.regs[1] == st.regions[2].base,
            )),
        ))
        clobber_caller_saved(st, f"csre_{st.steps}")
        res = z3.BitVec(f"csre_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_db_insert_storage_slot":
        obligations.append((
            f"csr_iss_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[4].base,
                _in_reg(st.regs[1], bv64(128), st.regions[1]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"csrs_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"csrs_{st.steps}")
        res = z3.BitVec(f"csrs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_root":
        obligations.append((
            f"csr_rt_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[4].base, st.regs[1] == st.regions[3].base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"csrr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"csrr_{st.steps}")
        res = z3.BitVec(f"csrr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_db_compute_storage_root")


def _inv_csr(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    sp = load_le(e.mem.base, db + bv64(24), 8)
    sl = load_le(e.mem.base, db + bv64(40), 8)
    return z3.And(
        st.regs[19] == e.regs[1],
        st.regs[20] == e.regs[2],
        st.regs[21] == e.regs[3],
        st.regs[22] == sp,
        st.regs[23] == sl,
        z3.ULE(st.regs[24], sl),
        *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
    )


register_spec(ProofSpec(
    name="mako_db_compute_storage_root",
    setup=_setup_csr,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(32), 8), _MAX_CAP),
        z3.ULE(
            load_le(st.mem.base, st.regs[0] + bv64(40), 8),
            load_le(st.mem.base, st.regs[0] + bv64(32), 8),
        ),
        z3.ULE(st.regs[5], _MAX_CAP),
    ),
    loops=(
        LoopInvariant(
            label=".Ldcsr_loop",
            invariant=_inv_csr,
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_csr_call_handler,
))


# ---------------------------------------------------------------------------
# 5. mako_db_process_account_root & 6. mako_db_compute_state_root
# ---------------------------------------------------------------------------
def _setup_par(st: SymState) -> None:
    db, scr = st.regs[0], st.regs[2]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accs", ap, ac << 7, writable=True),
        MemRegion("scr", scr, bv64(48), writable=False),
    ])


def _par_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 10)
    if target == "mako_db_account_is_empty":
        obligations.append((
            f"par_emp_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(st.regs[0], bv64(128), st.regions[1])),
        ))
        clobber_caller_saved(st, f"pare_{st.steps}")
        res = z3.BitVec(f"pare_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_db_compute_storage_root":
        obligations.append((
            f"par_csr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                _in_reg(st.regs[1], bv64(20), st.regions[1]),
                _in_reg(st.regs[2], bv64(32), st.regions[1]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"parcsr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"parcsr_{st.steps}")
        res = z3.BitVec(f"parcsr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
        ))
        st.regs[0] = res
        return
    if target == "mako_db_encode_account_rlp":
        obligations.append((
            f"par_ear_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(128), st.regions[1]),
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + st.regs[2], st.stack_top),
                st.regs[2] == bv64(128),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"parear_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"parear_{st.steps}")
        res = z3.BitVec(f"parear_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(70)), z3.ULE(res, bv64(110))))
        st.regs[0] = res
        return
    if target == "mako_keccak256":
        obligations.append((
            f"par_k_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
                _in_reg(st.regs[1], bv64(20), st.regions[1]),
                st.regs[2] == bv64(20),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"park_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"park_{st.steps}")
        return
    if target == "mako_mpt_insert":
        obligations.append((
            f"par_ins_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[1], stack_lo), st.regs[2] == bv64(32),
                z3.UGE(st.regs[3], stack_lo), z3.ULE(st.regs[4], bv64(110)),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"pari_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"pari_{st.steps}")
        res = z3.BitVec(f"pari_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_db_process_account_root")


register_spec(ProofSpec(
    name="mako_db_process_account_root",
    stack_limit=384,
    setup=_setup_par,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(8), 8), _MAX_CAP),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
    ),
    call_handler=_par_call_handler,
))


def _setup_stateroot(st: SymState) -> None:
    db, out_r, scr = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("out_root", out_r, bv64(32), writable=True),
        MemRegion("scr", scr, bv64(48), writable=False),
    ])


def _stateroot_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m0 = z3.Array("mem_0", BV64, BV8)
    acct_mpt = load_le(m0, st.regions[2].base, 8)
    saved = _preserve_stack(st, 8)
    if target == "mako_mpt_init":
        obligations.append((
            f"sr_init_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == acct_mpt),
        ))
        st.mem = _restore_stack(z3.Array(f"sri_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"sri_{st.steps}")
        return
    if target == "mako_db_process_account_root":
        al = load_le(m0, st.regions[0].base + bv64(16), 8)
        obligations.append((
            f"sr_par_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                z3.ULT(st.regs[1], al),
                st.regs[2] == st.regions[2].base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"srp_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"srp_{st.steps}")
        res = z3.BitVec(f"srp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_root":
        obligations.append((
            f"sr_rt_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == acct_mpt, st.regs[1] == st.regions[1].base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"srr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"srr_{st.steps}")
        res = z3.BitVec(f"srr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_db_compute_state_root")


def _inv_sr(e: SymState, st: SymState) -> z3.BoolRef:
    al = load_le(e.mem.base, e.regs[0] + bv64(16), 8)
    acct_mpt = load_le(e.mem.base, e.regs[2], 8)
    return z3.And(
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == al,
        st.regs[23] == acct_mpt,
        z3.ULE(st.regs[24], al),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_db_compute_state_root",
    setup=_setup_stateroot,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(16), 8), _MAX_CAP),
    loops=(
        LoopInvariant(
            label=".Ldstr_loop",
            invariant=_inv_sr,
            variant=lambda e, st: st.regs[22] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_stateroot_call_handler,
))
