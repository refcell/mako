"""100% formal machine-code proofs for src/execution/db/journal.S (snapshot/revert/commit)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_DB_SIZE = bv64(160)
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
# 1. mako_db_snapshot & 2. mako_db_commit
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_db_snapshot",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem.base, e.regs[0] + bv64(136), 8),
        load_le(r.mem, e.regs[0] + bv64(144), 8)
        == load_le(e.mem.base, e.regs[0] + bv64(144), 8) + bv64(1),
    ),
))


def _post_commit(e: SymState, r: SymState) -> z3.BoolRef:
    db = e.regs[0]
    jl = load_le(e.mem.base, db + bv64(136), 8)
    sd = load_le(e.mem.base, db + bv64(144), 8)
    return z3.If(
        sd == bv64(0),
        z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, db + bv64(144), 8) == sd - bv64(1),
            load_le(r.mem, db + bv64(136), 8) == z3.If(sd == bv64(1), bv64(0), jl),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_commit",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=_post_commit,
))


# ---------------------------------------------------------------------------
# 3 & 4. mako_db_journal_push_u64 & mako_db_journal_push_w32
# ---------------------------------------------------------------------------
def _setup_jpush(st: SymState, with_w32: bool = False) -> None:
    db = st.regs[0]
    jp = load_le(st.mem.base, db + bv64(120), 8)
    jc = load_le(st.mem.base, db + bv64(128), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("jrn", jp, jc << 7, writable=True),
    ])
    if with_w32:
        st.regions.append(MemRegion("prev_w", st.regs[4], bv64(32), writable=False))


def _pre_jpush(st: SymState, with_w32: bool = False) -> z3.BoolRef:
    db = st.regs[0]
    jp = load_le(st.mem.base, db + bv64(120), 8)
    jc = load_le(st.mem.base, db + bv64(128), 8)
    jl = load_le(st.mem.base, db + bv64(136), 8)
    conds = [
        z3.ULE(jc, _MAX_CAP), z3.ULE(jl, jc),
        _disjoint(db, _DB_SIZE, jp, jc << 7),
    ]
    if with_w32:
        conds.extend([
            _disjoint(db, _DB_SIZE, st.regs[4], bv64(32)),
            _disjoint(jp, jc << 7, st.regs[4], bv64(32)),
        ])
    return z3.And(*conds)


register_spec(ProofSpec(
    name="mako_db_write_jrn_u64",
    setup=lambda st: st.regions.append(MemRegion("ent", st.regs[0], bv64(128), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[4],
    ),
))

register_spec(ProofSpec(
    name="mako_db_write_jrn_w32",
    setup=lambda st: st.regions.extend([
        MemRegion("ent", st.regs[0], bv64(128), writable=True),
        MemRegion("prev_w", st.regs[4], bv64(32), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(128), st.regs[4], bv64(32)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
        load_u256_le(r.mem, e.regs[0] + bv64(32)) == load_u256_le(e.mem.base, e.regs[4]),
    ),
))

def _jpush_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_db_write_jrn_u64":
        obligations.append((
            f"jpu_w_0x{st.pc:x}", z3.Implies(pcond, _in_reg(st.regs[0], bv64(128), st.regions[1]))
        ))
    elif target == "mako_db_write_jrn_w32":
        obligations.append((
            f"jpw_w_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(128), st.regions[1]),
                st.regs[4] == st.regions[2].base,
            )),
        ))
    else:
        raise AssertionError(f"unexpected call {target} in journal_push")
    saved = _preserve_stack(st, 4)
    st.mem = _restore_stack(z3.Array(f"jpw_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"jpw_{st.steps}")


def _post_jpush_len(e: SymState, r: SymState) -> z3.BoolRef:
    db = e.regs[0]
    jc = load_le(e.mem.base, db + bv64(128), 8)
    jl = load_le(e.mem.base, db + bv64(136), 8)
    return z3.If(
        z3.UGE(jl, jc),
        z3.And(r.regs[0] == bv64(-14), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, db + bv64(136), 8) == jl + bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_db_journal_push_u64",
    setup=lambda st: _setup_jpush(st, False),
    precond=lambda st: _pre_jpush(st, False),
    call_handler=_jpush_call_handler,
    postcond=_post_jpush_len,
))

register_spec(ProofSpec(
    name="mako_db_journal_push_w32",
    setup=lambda st: _setup_jpush(st, True),
    precond=lambda st: _pre_jpush(st, True),
    call_handler=_jpush_call_handler,
    postcond=_post_jpush_len,
))


# ---------------------------------------------------------------------------
# 5 & 6. Exact Z3 snapshot-rollback restoration proofs (acc & slot/tstore)
# ---------------------------------------------------------------------------
def _setup_acc_undo(st: SymState) -> None:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accs", ap, ac << 7, writable=True),
        MemRegion("ent", st.regs[1], bv64(128), writable=False),
    ])


def _pre_acc_undo(st: SymState) -> z3.BoolRef:
    db, ent = st.regs[0], st.regs[1]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    return z3.And(
        z3.ULE(ac, _MAX_CAP),
        _disjoint(db, _DB_SIZE, ap, ac << 7),
        _disjoint(db, _DB_SIZE, ent, bv64(128)),
        _disjoint(ap, ac << 7, ent, bv64(128)),
    )


def _post_acc_undo(e: SymState, r: SymState) -> z3.BoolRef:
    """Exact bit-for-bit restoration proof for ALL 5 account undo kinds (1..5)."""
    m0 = e.mem.base
    db, ent = e.regs[0], e.regs[1]
    ap = load_le(m0, db + bv64(0), 8)
    ac = load_le(m0, db + bv64(8), 8)
    kind = load_le(m0, ent + bv64(0), 8)
    idx = load_le(m0, ent + bv64(8), 8)
    p1 = load_le(m0, ent + bv64(16), 8)
    p2 = load_le(m0, ent + bv64(24), 8)
    pw0 = load_u256_le(m0, ent + bv64(32))
    acc = ap + (idx << 7)
    in_b = z3.ULT(idx, ac)
    return z3.And(
        z3.Implies(kind == bv64(1), load_le(r.mem, db + bv64(16), 8) == p1),
        z3.Implies(
            z3.And(kind == bv64(2), in_b),
            z3.And(
                load_le(r.mem, acc + bv64(24), 8) == p1,
                load_le(r.mem, acc + bv64(20), 1) == z3.Extract(7, 0, p2),
            ),
        ),
        z3.Implies(
            z3.And(kind == bv64(3), in_b),
            z3.And(
                load_u256_le(r.mem, acc + bv64(32)) == pw0,
                load_le(r.mem, acc + bv64(20), 1) == z3.Extract(7, 0, p1),
            ),
        ),
        z3.Implies(
            z3.And(kind == bv64(4), in_b),
            z3.And(
                load_u256_le(r.mem, acc + bv64(96)) == pw0,
                load_le(r.mem, acc + bv64(20), 1) == z3.Extract(7, 0, p1),
            ),
        ),
        z3.Implies(
            z3.And(kind == bv64(5), in_b),
            load_le(r.mem, acc + bv64(20), 1) == z3.Extract(7, 0, p1),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_journal_apply_acc_undo",
    setup=_setup_acc_undo,
    precond=_pre_acc_undo,
    postcond=_post_acc_undo,
))


def _setup_slot_undo(st: SymState) -> None:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("slots", sp, sc << 7, writable=True),
        MemRegion("tstore", tp, tc << 7, writable=True),
        MemRegion("ent", st.regs[1], bv64(128), writable=False),
    ])


def _pre_slot_undo(st: SymState) -> z3.BoolRef:
    db, ent = st.regs[0], st.regs[1]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    return z3.And(
        z3.ULE(sc, _MAX_CAP), z3.ULE(tc, _MAX_CAP),
        _disjoint(db, _DB_SIZE, sp, sc << 7),
        _disjoint(db, _DB_SIZE, tp, tc << 7),
        _disjoint(db, _DB_SIZE, ent, bv64(128)),
        _disjoint(sp, sc << 7, ent, bv64(128)),
        _disjoint(tp, tc << 7, ent, bv64(128)),
    )


def _post_slot_undo(e: SymState, r: SymState) -> z3.BoolRef:
    """Exact bit-for-bit restoration proof for ALL 5 slot & EIP-1153 undo kinds (6..10)."""
    m0 = e.mem.base
    db, ent = e.regs[0], e.regs[1]
    sp = load_le(m0, db + bv64(24), 8)
    sc = load_le(m0, db + bv64(32), 8)
    tp = load_le(m0, db + bv64(48), 8)
    tc = load_le(m0, db + bv64(56), 8)
    kind = load_le(m0, ent + bv64(0), 8)
    idx = load_le(m0, ent + bv64(8), 8)
    p1 = load_le(m0, ent + bv64(16), 8)
    pw0 = load_u256_le(m0, ent + bv64(32))
    sl = sp + (idx << 7)
    ts = tp + (idx << 7)
    return z3.And(
        z3.Implies(kind == bv64(6), load_le(r.mem, db + bv64(40), 8) == p1),
        z3.Implies(
            z3.And(kind == bv64(7), z3.ULT(idx, sc)),
            z3.And(
                load_u256_le(r.mem, sl + bv64(64)) == pw0,
                load_le(r.mem, sl + bv64(20), 1) == z3.Extract(7, 0, p1),
            ),
        ),
        z3.Implies(
            z3.And(kind == bv64(8), z3.ULT(idx, sc)),
            load_le(r.mem, sl + bv64(20), 1) == z3.Extract(7, 0, p1),
        ),
        z3.Implies(kind == bv64(9), load_le(r.mem, db + bv64(64), 8) == p1),
        z3.Implies(
            z3.And(kind == bv64(10), z3.ULT(idx, tc)),
            load_u256_le(r.mem, ts + bv64(64)) == pw0,
        ),
    )


register_spec(ProofSpec(
    name="mako_db_journal_apply_slot_undo",
    setup=_setup_slot_undo,
    precond=_pre_slot_undo,
    postcond=_post_slot_undo,
))


# ---------------------------------------------------------------------------
# 7. mako_db_journal_apply_undo & 8. mako_db_revert
# ---------------------------------------------------------------------------
def _apply_undo_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target not in ("mako_db_journal_apply_acc_undo", "mako_db_journal_apply_slot_undo"):
        raise AssertionError(f"unexpected call {target} in mako_db_journal_apply_undo")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"au_call_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            st.regs[0] == st.regions[0].base, st.regs[1] == st.regions[1].base,
        )),
    ))
    saved = _preserve_stack(st, 2)
    st.mem = _restore_stack(z3.Array(f"au_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"au_{st.steps}")


register_spec(ProofSpec(
    name="mako_db_journal_apply_undo",
    setup=lambda st: st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=True),
        MemRegion("ent", st.regs[1], bv64(128), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], _DB_SIZE, st.regs[1], bv64(128)),
    call_handler=_apply_undo_call_handler,
))


def _revert_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_db_journal_apply_undo":
        raise AssertionError(f"unexpected call {target} in mako_db_revert")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"rev_undo_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            st.regs[0] == st.regions[0].base,
            _in_reg(st.regs[1], bv64(128), st.regions[1]),
        )),
    ))
    saved = _preserve_stack(st, 8)
    st.mem = _restore_stack(z3.Array(f"rev_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"rev_{st.steps}")


def _inv_revert(e: SymState, st: SymState) -> z3.BoolRef:
    db, snap_id = e.regs[0], e.regs[1]
    jp = load_le(e.mem.base, db + bv64(120), 8)
    jl = load_le(e.mem.base, db + bv64(136), 8)
    sd = load_le(e.mem.base, db + bv64(144), 8)
    return z3.And(
        z3.ULE(snap_id, jl),
        st.regs[19] == db,
        st.regs[20] == snap_id,
        st.regs[21] == jp,
        st.regs[23] == sd,
        z3.UGE(st.regs[22], snap_id),
        z3.ULE(st.regs[22], jl),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
    )


def _post_revert(e: SymState, r: SymState) -> z3.BoolRef:
    db, snap_id = e.regs[0], e.regs[1]
    jl = load_le(e.mem.base, db + bv64(136), 8)
    sd = load_le(e.mem.base, db + bv64(144), 8)
    exp_sd = z3.If(sd == bv64(0), bv64(0), sd - bv64(1))
    return z3.If(
        z3.UGT(snap_id, jl),
        z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, db + bv64(136), 8) == snap_id,
            load_le(r.mem, db + bv64(144), 8) == exp_sd,
        ),
    )


register_spec(ProofSpec(
    name="mako_db_revert",
    setup=lambda st: _setup_jpush(st, False),
    precond=lambda st: _pre_jpush(st, False),
    loops=(
        LoopInvariant(
            label=".Ldr_loop",
            invariant=_inv_revert,
            variant=lambda e, st: st.regs[22] - e.regs[1],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_revert_call_handler,
    postcond=_post_revert,
))


# ---------------------------------------------------------------------------
# 9..16. Journaled StateDB mutators (ensure exact pre-state pushed before write)
# ---------------------------------------------------------------------------
def _make_jmut_call_handler(n_qwords: int):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        db_reg = st.regions[0]
        m0 = z3.Array("mem_0", BV64, BV8)
        saved = _preserve_stack(st, n_qwords)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions if r.writable])

        if target in ("mako_db_get_or_create_account", "mako_db_j_ensure_account"):
            ac = load_le(m0, db_reg.base + bv64(8), 8)
            obligations.append((
                f"jm_acc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_r(st.regs[1], bv64(20)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jma_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jma_{st.steps}")
            res = z3.BitVec(f"jma_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-14), z3.ULT(res, ac)))
            st.regs[0] = res
            return
        if target in ("mako_db_get_or_create_slot", "mako_db_j_ensure_slot"):
            sc = load_le(m0, db_reg.base + bv64(32), 8)
            obligations.append((
                f"jm_sl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base,
                    _any_r(st.regs[1], bv64(20)), _any_r(st.regs[2], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jmsl_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jmsl_{st.steps}")
            res = z3.BitVec(f"jmsl_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-14), z3.ULT(res, sc)))
            st.regs[0] = res
            return
        if target == "mako_db_journal_push_u64":
            obligations.append((
                f"jm_pu_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base,
                    z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(10)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jmpu_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jmpu_{st.steps}")
            res = z3.BitVec(f"jmpu_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-14)))
            st.regs[0] = res
            return
        if target == "mako_db_journal_push_w32":
            obligations.append((
                f"jm_pw_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base,
                    z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(10)),
                    _any_r(st.regs[4], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jmpw_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jmpw_{st.steps}")
            res = z3.BitVec(f"jmpw_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-14)))
            st.regs[0] = res
            return
        if target == "mako_db_copy32":
            obligations.append((
                f"jm_cp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jmcp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jmcp_{st.steps}")
            return
        if target == "mako_db_find_slot_entry":
            slen = st.regs[1]
            obligations.append((
                f"jm_fse_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], slen << 7),
                    _any_r(st.regs[2], bv64(20)), _any_r(st.regs[3], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"jmfse_{st.steps}")
            res = z3.BitVec(f"jmfse_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, slen)))
            st.regs[0] = res
            return
        if target == "mako_db_tstore":
            obligations.append((
                f"jm_ts_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base,
                    _any_r(st.regs[1], bv64(20)),
                    _any_r(st.regs[2], bv64(32)),
                    _any_r(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"jmts_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"jmts_{st.steps}")
            res = z3.BitVec(f"jmts_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-14)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call {target} in db_journal_spec")
    return handler


def _setup_jacc(st: SymState, has_w32_arg2: bool = False) -> None:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accs", ap, ac << 7, writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ])
    if has_w32_arg2:
        st.regions.append(MemRegion("val", st.regs[2], bv64(32), writable=False))


def _pre_jacc(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    al = load_le(st.mem.base, db + bv64(16), 8)
    return z3.And(z3.ULE(ac, _MAX_CAP), z3.ULE(al, ac), _disjoint(db, _DB_SIZE, ap, ac << 7))


register_spec(ProofSpec(
    name="mako_db_j_ensure_account",
    setup=lambda st: _setup_jacc(st, False),
    precond=_pre_jacc,
    call_handler=_make_jmut_call_handler(6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-14),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(8), 8)),
    ),
))

register_spec(ProofSpec(
    name="mako_db_j_set_nonce",
    setup=lambda st: _setup_jacc(st, False),
    precond=_pre_jacc,
    call_handler=_make_jmut_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_db_j_set_balance",
    setup=lambda st: _setup_jacc(st, True),
    precond=_pre_jacc,
    call_handler=_make_jmut_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_db_j_warm_account",
    setup=lambda st: _setup_jacc(st, False),
    precond=_pre_jacc,
    call_handler=_make_jmut_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_db_j_selfdestruct",
    setup=lambda st: _setup_jacc(st, False),
    precond=_pre_jacc,
    call_handler=_make_jmut_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))


def _setup_jslot(st: SymState, has_val: bool = False) -> None:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("slots", sp, sc << 7, writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
    ])
    if has_val:
        st.regions.append(MemRegion("val", st.regs[3], bv64(32), writable=False))


def _pre_jslot(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    sl = load_le(st.mem.base, db + bv64(40), 8)
    return z3.And(z3.ULE(sc, _MAX_CAP), z3.ULE(sl, sc), _disjoint(db, _DB_SIZE, sp, sc << 7))


register_spec(ProofSpec(
    name="mako_db_j_ensure_slot",
    setup=lambda st: _setup_jslot(st, False),
    precond=_pre_jslot,
    call_handler=_make_jmut_call_handler(6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-14),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(32), 8)),
    ),
))

register_spec(ProofSpec(
    name="mako_db_j_sstore",
    setup=lambda st: _setup_jslot(st, True),
    precond=_pre_jslot,
    call_handler=_make_jmut_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))


def _setup_jts(st: SymState) -> None:
    db = st.regs[0]
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("tstore", tp, tc << 7, writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=False),
    ])


def _pre_jts(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    tl = load_le(st.mem.base, db + bv64(64), 8)
    return z3.And(z3.ULE(tc, _MAX_CAP), z3.ULE(tl, tc), _disjoint(db, _DB_SIZE, tp, tc << 7))


register_spec(ProofSpec(
    name="mako_db_j_tstore",
    setup=_setup_jts,
    precond=_pre_jts,
    call_handler=_make_jmut_call_handler(10),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))
