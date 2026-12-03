"""100% formal machine-code proofs for src/execution/db/diff_archive.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_HIST_SIZE = bv64(64)
_HIST_ENT_SIZE = bv64(256)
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


def _make_da_call_handler(n_qwords: int, save_cs_qwords: int = 0):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        keep_n = save_cs_qwords if save_cs_qwords > 0 else n_qwords
        saved = _preserve_stack(st, keep_n)
        stk_reg = MemRegion("stk", st.sp, bv64(n_qwords * 8), writable=True)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_reg(a, sz, stk_reg), *[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(
                _in_reg(a, sz, stk_reg),
                *[_in_reg(a, sz, r) for r in st.regions if r.writable],
            )

        if target == "mako_db_copy20":
            obligations.append((
                f"da_c20_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(20)), _any_r(st.regs[1], bv64(20)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dac20_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dac20_{st.steps}")
            return

        if target == "mako_db_copy32":
            obligations.append((
                f"da_c32_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dac32_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dac32_{st.steps}")
            return

        if target == "mako_u256_is_zero":
            obligations.append((
                f"da_u0_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], bv64(32))),
            ))
            clobber_caller_saved(st, f"dau0_{st.steps}")
            res = z3.BitVec(f"dau0_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return

        if target == "mako_trie_memcpy":
            obligations.append((
                f"da_mc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"damc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"damc_{st.steps}")
            return

        if target == "mako_hist_append":
            obligations.append((
                f"da_ha_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _HIST_SIZE),
                    _any_r(st.regs[2], st.regs[3]),
                    z3.UGE(st.regs[3], bv64(1)),
                    z3.ULE(st.regs[3], bv64(64)),
                    z3.ULE(st.regs[5], bv64(128)),
                    _any_r(st.regs[4], st.regs[5]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"daha_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"daha_{st.steps}")
            rc = z3.BitVec(f"daha_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_hist_get_at":
            cap = st.regs[5]
            obligations.append((
                f"da_hg_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _HIST_SIZE),
                    _any_r(st.regs[2], st.regs[3]),
                    z3.UGE(st.regs[3], bv64(1)),
                    z3.ULE(st.regs[3], bv64(64)),
                    _any_w(st.regs[4], cap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dahg_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dahg_{st.steps}")
            rc = z3.BitVec(f"dahg_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, cap)))
            st.regs[0] = rc
            return

        if target in (
            "mako_db_hist_archive_account",
            "mako_db_hist_archive_slot",
            "mako_db_hist_archive_accounts",
            "mako_db_hist_archive_slots",
        ):
            ent_sz = _DB_SIZE if target.endswith("s") else _ACC_SIZE
            obligations.append((
                f"da_sub_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _HIST_SIZE),
                    _any_r(st.regs[2], ent_sz),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dasub_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dasub_{st.steps}")
            rc = z3.BitVec(f"dasub_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        raise RuntimeError(f"Unexpected call target {target}")

    return handler


# 1. mako_db_hist_archive_account
register_spec(ProofSpec(
    name="mako_db_hist_archive_account",
    setup=lambda st: st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("acc", st.regs[2], _ACC_SIZE, writable=False),
    ]),
    call_handler=_make_da_call_handler(10, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 2. mako_db_hist_archive_slot
register_spec(ProofSpec(
    name="mako_db_hist_archive_slot",
    setup=lambda st: st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("slot", st.regs[2], _SLOT_SIZE, writable=False),
    ]),
    call_handler=_make_da_call_handler(14, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 3. mako_db_hist_archive_accounts
def _setup_haas(st: SymState) -> None:
    ap = load_le(st.mem.base, st.regs[2] + bv64(0), 8)
    al = load_le(st.mem.base, st.regs[2] + bv64(16), 8)
    st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=False),
        MemRegion("accs", ap, al << 7, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_hist_archive_accounts",
    setup=_setup_haas,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[2] + bv64(16), 8), _MAX_TBL),
    call_handler=_make_da_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lhaas_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == load_le(e.mem.base, e.regs[2] + bv64(0), 8),
                st.regs[22] == load_le(e.mem.base, e.regs[2] + bv64(16), 8),
                st.regs[23] == e.regs[3],
                z3.ULE(st.regs[24], st.regs[22]),
            ),
            variant=lambda e, st: st.regs[22] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 4. mako_db_hist_archive_slots
def _setup_hass(st: SymState) -> None:
    sp_p = load_le(st.mem.base, st.regs[2] + bv64(24), 8)
    sl = load_le(st.mem.base, st.regs[2] + bv64(40), 8)
    st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=False),
        MemRegion("slots", sp_p, sl << 7, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_hist_archive_slots",
    setup=_setup_hass,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[2] + bv64(40), 8), _MAX_TBL),
    call_handler=_make_da_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lhass_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == load_le(e.mem.base, e.regs[2] + bv64(24), 8),
                st.regs[22] == load_le(e.mem.base, e.regs[2] + bv64(40), 8),
                st.regs[23] == e.regs[3],
                z3.ULE(st.regs[24], st.regs[22]),
            ),
            variant=lambda e, st: st.regs[22] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 5. mako_db_hist_archive_block
register_spec(ProofSpec(
    name="mako_db_hist_archive_block",
    setup=lambda st: st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=False),
    ]),
    call_handler=_make_da_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 6. mako_db_hist_get_account_at
register_spec(ProofSpec(
    name="mako_db_hist_get_account_at",
    setup=lambda st: st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=False),
        MemRegion("addr", st.regs[2], bv64(20), writable=False),
        MemRegion("out_body", st.regs[3], bv64(104), writable=True),
    ]),
    call_handler=_make_da_call_handler(10, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(1), r.regs[0] == bv64(0), r.regs[0] < bv64(0),
    ),
))

# 7. mako_db_hist_get_slot_at
register_spec(ProofSpec(
    name="mako_db_hist_get_slot_at",
    setup=lambda st: st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=False),
        MemRegion("addr", st.regs[2], bv64(20), writable=False),
        MemRegion("skey", st.regs[3], bv64(32), writable=False),
        MemRegion("out_val", st.regs[4], bv64(32), writable=True),
    ]),
    call_handler=_make_da_call_handler(14, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(1), r.regs[0] == bv64(0), r.regs[0] < bv64(0),
    ),
))


# 8. mako_db_hist_unwind_above
def _setup_hua(st: SymState) -> None:
    ep = load_le(st.mem.base, st.regs[0] + bv64(0), 8)
    el = load_le(st.mem.base, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("hist", st.regs[0], _HIST_SIZE, writable=True),
        MemRegion("ents", ep, el << 8, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_hist_unwind_above",
    setup=_setup_hua,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(16), 8), _MAX_TBL),
    call_handler=_make_da_call_handler(10),
    loops=(
        LoopInvariant(
            label=".Lhua_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == load_le(e.mem.base, e.regs[0] + bv64(0), 8),
                st.regs[22] == load_le(e.mem.base, e.regs[0] + bv64(16), 8),
                z3.ULE(st.regs[23], st.regs[22]),
                z3.ULE(st.regs[24], st.regs[23]),
                z3.Implies(st.regs[24] != bv64(0), z3.ULE(st.regs[25], e.regs[1])),
                z3.Implies(st.regs[24] != bv64(0), z3.ULE(st.regs[26], st.regs[25])),
            ),
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 25, 26, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
        load_le(r.mem, e.regs[0] + bv64(16), 8)
        == load_le(e.mem.base, e.regs[0] + bv64(16), 8) - r.regs[0],
        z3.Implies(
            load_le(r.mem, e.regs[0] + bv64(40), 8) != bv64(0),
            z3.And(
                z3.ULE(load_le(r.mem, e.regs[0] + bv64(32), 8), e.regs[1]),
                z3.ULE(
                    load_le(r.mem, e.regs[0] + bv64(24), 8),
                    load_le(r.mem, e.regs[0] + bv64(32), 8),
                ),
            ),
        ),
    ),
))
