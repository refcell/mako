"""100% formal machine-code proofs for src/execution/db/block_lifecycle.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_DB_SIZE = bv64(160)
_ACC_SIZE = bv64(128)
_SLOT_SIZE = bv64(128)
_MAX_TBL = bv64(1 << 16)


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


def _make_bl_call_handler(n_qwords: int):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        saved = _preserve_stack(st, n_qwords)
        stk_reg = MemRegion("stk", st.sp, bv64(n_qwords * 8), writable=True)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_reg(a, sz, stk_reg), *[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(
                _in_reg(a, sz, stk_reg),
                *[_in_reg(a, sz, r) for r in st.regions if r.writable],
            )

        if target == "mako_db_addr_eq":
            obligations.append((
                f"bl_aeq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(20)), _any_r(st.regs[1], bv64(20)),
                )),
            ))
            clobber_caller_saved(st, f"blaeq_{st.steps}")
            res = z3.BitVec(f"blaeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return

        if target == "mako_db_copy32":
            obligations.append((
                f"bl_c32_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"blc32_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"blc32_{st.steps}")
            return

        if target == "mako_db_account_is_empty":
            obligations.append((
                f"bl_emp_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], _ACC_SIZE)),
            ))
            clobber_caller_saved(st, f"blemp_{st.steps}")
            res = z3.BitVec(f"blemp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return

        if target == "mako_db_purge_addr_slots":
            obligations.append((
                f"bl_pas_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE), _any_r(st.regs[1], bv64(20)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"blpas_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"blpas_{st.steps}")
            return

        if target == "mako_u256_is_zero":
            obligations.append((
                f"bl_u0_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], bv64(32))),
            ))
            clobber_caller_saved(st, f"blu0_{st.steps}")
            res = z3.BitVec(f"blu0_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return

        if target == "mako_trie_memcpy":
            obligations.append((
                f"bl_mc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"blmc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"blmc_{st.steps}")
            return

        if target in (
            "mako_db_clear_tstore",
            "mako_db_clear_journal",
            "mako_db_finalize_accounts_tx",
            "mako_db_sync_slots_tx",
            "mako_db_end_tx",
            "mako_db_compact_accounts",
            "mako_db_compact_slots",
        ):
            obligations.append((
                f"bl_db_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _DB_SIZE)),
            ))
            st.mem = _restore_stack(z3.Array(f"bldb_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"bldb_{st.steps}")
            return

        raise RuntimeError(f"Unexpected call target {target}")

    return handler


# 1. mako_db_clear_tstore
register_spec(ProofSpec(
    name="mako_db_clear_tstore",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(64), 8) == bv64(0),
))

# 2. mako_db_clear_journal
register_spec(ProofSpec(
    name="mako_db_clear_journal",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(136), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(144), 8) == bv64(0),
    ),
))


# 3. mako_db_purge_addr_slots
def _setup_pas(st: SymState) -> None:
    sp_p = load_le(st.mem.base, st.regs[0] + bv64(24), 8)
    sl = load_le(st.mem.base, st.regs[0] + bv64(40), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=False),
        MemRegion("slots", sp_p, sl << 7, writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_purge_addr_slots",
    setup=_setup_pas,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(40), 8), _MAX_TBL),
    call_handler=_make_bl_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lpas_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(40), 8),
                st.regs[21] == e.regs[1],
                z3.ULE(st.regs[22], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# 4. mako_db_sync_slots_tx
def _setup_sst(st: SymState) -> None:
    sp_p = load_le(st.mem.base, st.regs[0] + bv64(24), 8)
    sl = load_le(st.mem.base, st.regs[0] + bv64(40), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=False),
        MemRegion("slots", sp_p, sl << 7, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_sync_slots_tx",
    setup=_setup_sst,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(40), 8), _MAX_TBL),
    call_handler=_make_bl_call_handler(6),
    loops=(
        LoopInvariant(
            label=".Lsst_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[19] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(40), 8),
                z3.ULE(st.regs[21], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# 5. mako_db_finalize_accounts_tx
def _setup_fat(st: SymState) -> None:
    ap = load_le(st.mem.base, st.regs[0] + bv64(0), 8)
    al = load_le(st.mem.base, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=True),
        MemRegion("accs", ap, al << 7, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_finalize_accounts_tx",
    setup=_setup_fat,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(16), 8), _MAX_TBL),
    call_handler=_make_bl_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lfat_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(0), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[0] + bv64(16), 8),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))

# 6. mako_db_end_tx
register_spec(ProofSpec(
    name="mako_db_end_tx",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    call_handler=_make_bl_call_handler(4),
    postcond=lambda e, r: z3.BoolVal(True),
))


# 7. mako_db_compact_accounts
register_spec(ProofSpec(
    name="mako_db_compact_accounts",
    setup=_setup_fat,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(16), 8), _MAX_TBL),
    call_handler=_make_bl_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lca_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(0), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[0] + bv64(16), 8),
                z3.ULE(st.regs[22], st.regs[21]),
                z3.ULE(st.regs[23], st.regs[22]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == r.regs[0],
    ),
))


# 8. mako_db_compact_slots
def _setup_cs(st: SymState) -> None:
    sp_p = load_le(st.mem.base, st.regs[0] + bv64(24), 8)
    sl = load_le(st.mem.base, st.regs[0] + bv64(40), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=True),
        MemRegion("slots", sp_p, sl << 7, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_compact_slots",
    setup=_setup_cs,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(40), 8), _MAX_TBL),
    call_handler=_make_bl_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lcs_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[0] + bv64(40), 8),
                z3.ULE(st.regs[22], st.regs[21]),
                z3.ULE(st.regs[23], st.regs[22]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(40), 8)),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == r.regs[0],
    ),
))

# 9. mako_db_finalize_block
register_spec(ProofSpec(
    name="mako_db_finalize_block",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    call_handler=_make_bl_call_handler(4),
    postcond=lambda e, r: z3.BoolVal(True),
))
