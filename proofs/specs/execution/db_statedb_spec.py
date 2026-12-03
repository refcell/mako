"""100% formal machine-code proofs for src/execution/db/statedb.S (static-arena StateDB)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_DB_SIZE = bv64(160)
_MAX_CAP = bv64(65536)
_MAX_CBUF = bv64(1 << 24)
_KECCAK_EMPTY = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)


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


def _load_addr160(mem: z3.ArrayRef | SymMem, base: z3.BitVecRef) -> z3.BitVecRef:
    w0 = load_le(mem, base + bv64(0), 8)
    w1 = load_le(mem, base + bv64(8), 8)
    w2 = load_le(mem, base + bv64(16), 4)
    return z3.Concat(w2, w1, w0)


# ---------------------------------------------------------------------------
# 1..7. Core leaf primitives (KECCAK_EMPTY, init, bindings, addr/word copies)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_db_empty_code_hash",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True)),
    postcond=lambda e, r: z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i), 1) == z3.BitVecVal(_KECCAK_EMPTY[i], 8)
        for i in range(32)
    ]),
))

register_spec(ProofSpec(
    name="mako_db_init",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == bv64(0) for i in range(20)
    ]),
))

register_spec(ProofSpec(
    name="mako_db_bind_tables",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(32), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(48), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(56), 8) == e.regs[6],
        load_le(r.mem, e.regs[0] + bv64(64), 8) == bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_db_bind_code_journal",
    setup=lambda st: st.regions.append(MemRegion("db", st.regs[0], _DB_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(72), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(80), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(88), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(96), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(104), 8) == e.regs[4],
        load_le(r.mem, e.regs[0] + bv64(112), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(120), 8) == e.regs[5],
        load_le(r.mem, e.regs[0] + bv64(128), 8) == e.regs[6],
        load_le(r.mem, e.regs[0] + bv64(136), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(144), 8) == bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_db_addr_eq",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(20), writable=False),
        MemRegion("b", st.regs[1], bv64(20), writable=False),
    ]),
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem),
        r.regs[0] == z3.If(
            _load_addr160(e.mem.base, e.regs[0]) == _load_addr160(e.mem.base, e.regs[1]),
            bv64(1), bv64(0),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_db_copy20",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(20), writable=True),
        MemRegion("src", st.regs[1], bv64(20), writable=False),
    ]),
    postcond=lambda e, r: (
        _load_addr160(r.mem, e.regs[0]) == _load_addr160(e.mem.base, e.regs[1])
    ),
))

register_spec(ProofSpec(
    name="mako_db_copy32",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ]),
    postcond=lambda e, r: (
        load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem.base, e.regs[1])
    ),
))


# ---------------------------------------------------------------------------
# 8..12. Account table lookup, creation, nonce, balance, EIP-2929 warm
# ---------------------------------------------------------------------------
def _setup_acc_op(st: SymState, writable: bool = True) -> None:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=writable),
        MemRegion("accs", acc_p, acc_c << 7, writable=writable),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ])


def _pre_acc_op(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    acc_p = load_le(st.mem.base, db + bv64(0), 8)
    acc_c = load_le(st.mem.base, db + bv64(8), 8)
    acc_l = load_le(st.mem.base, db + bv64(16), 8)
    return z3.And(
        z3.ULE(acc_c, _MAX_CAP),
        z3.ULE(acc_l, acc_c),
        _disjoint(db, _DB_SIZE, acc_p, acc_c << 7),
        _disjoint(db, _DB_SIZE, st.regs[1], bv64(20)),
        _disjoint(acc_p, acc_c << 7, st.regs[1], bv64(20)),
    )


def _fa_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_db_addr_eq":
        raise AssertionError(f"unexpected call {target} in mako_db_find_account")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"fa_eq_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(st.regs[0], bv64(20), st.regions[1]),
            st.regs[1] == st.regions[2].base,
        )),
    ))
    clobber_caller_saved(st, f"faeq_{st.steps}")
    res = z3.BitVec(f"faeq_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
    st.regs[0] = res


def _inv_fa(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    acc_p = load_le(e.mem.base, db + bv64(0), 8)
    acc_l = load_le(e.mem.base, db + bv64(16), 8)
    return z3.And(
        st.regs[19] == acc_p,
        st.regs[20] == acc_l,
        st.regs[21] == e.regs[1],
        z3.ULE(st.regs[22], acc_l),
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_db_find_account",
    setup=lambda st: _setup_acc_op(st, writable=False),
    precond=_pre_acc_op,
    loops=(
        LoopInvariant(
            label=".Ldfa_loop",
            invariant=_inv_fa,
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_fa_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-13),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
    ),
))


def _make_db_call_handler(n_qwords: int):
    """Unified compositional verifier for StateDB account, code, storage, and tstore helpers."""
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        db_reg = st.regions[0]
        m0 = z3.Array("mem_0", BV64, BV8)
        saved = _preserve_stack(st, n_qwords)
        stack_lo = st.stack_top - bv64(st.stack_limit)

        def _in_stk(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.And(z3.UGE(a, stack_lo), z3.ULE(a + sz, st.stack_top))

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_stk(a, sz), *[_in_reg(a, sz, r) for r in st.regions if r.writable])

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_stk(a, sz), *[_in_reg(a, sz, r) for r in st.regions])

        if target in ("mako_db_addr_eq", "mako_trie_eq32"):
            sz = bv64(20) if target == "mako_db_addr_eq" else bv64(32)
            obligations.append((
                f"db_eq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(_any_r(st.regs[0], sz), _any_r(st.regs[1], sz))),
            ))
            clobber_caller_saved(st, f"dbeq_{st.steps}")
            res = z3.BitVec(f"dbeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target in ("mako_db_copy20", "mako_db_copy32"):
            sz = bv64(20) if target == "mako_db_copy20" else bv64(32)
            obligations.append((
                f"db_cp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(_any_w(st.regs[0], sz), _any_r(st.regs[1], sz))),
            ))
            st.mem = _restore_stack(z3.Array(f"dbcp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbcp_{st.steps}")
            return
        if target in ("mako_trie_empty_root", "mako_db_empty_code_hash"):
            obligations.append((
                f"db_eh_0x{st.pc:x}", z3.Implies(pcond, _any_w(st.regs[0], bv64(32))),
            ))
            st.mem = _restore_stack(z3.Array(f"dbeh_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbeh_{st.steps}")
            return
        if target == "mako_keccak256":
            obligations.append((
                f"db_kec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dbk_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbk_{st.steps}")
            return
        if target == "mako_trie_memcpy":
            obligations.append((
                f"db_mcpy_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dbmc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbmc_{st.steps}")
            st.regs[0] = st.regs[2]
            return
        if target == "mako_db_find_account":
            acc_l = load_le(m0, db_reg.base + bv64(16), 8)
            obligations.append((
                f"db_fa_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_r(st.regs[1], bv64(20)),
                )),
            ))
            clobber_caller_saved(st, f"dbfa_{st.steps}")
            res = z3.BitVec(f"dbfa_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, acc_l)))
            st.regs[0] = res
            return
        if target == "mako_db_get_or_create_account":
            acc_c = load_le(m0, db_reg.base + bv64(8), 8)
            obligations.append((
                f"db_gca_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_r(st.regs[1], bv64(20)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dbgca_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbgca_{st.steps}")
            res = z3.BitVec(f"dbgca_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-14), z3.ULT(res, acc_c)))
            st.regs[0] = res
            return
        if target == "mako_db_find_code":
            code_l = load_le(m0, db_reg.base + bv64(88), 8)
            obligations.append((
                f"db_fc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_r(st.regs[1], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"dbfc_{st.steps}")
            res = z3.BitVec(f"dbfc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, code_l)))
            st.regs[0] = res
            return
        if target == "mako_db_put_code":
            obligations.append((
                f"db_pc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_w(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dbpc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbpc_{st.steps}")
            res = z3.BitVec(f"dbpc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-4), res == bv64(-14)))
            st.regs[0] = res
            return
        if target == "mako_db_find_slot_entry":
            base_p, slen = st.regs[0], st.regs[1]
            obligations.append((
                f"db_fse_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(base_p, slen << 7),
                    _any_r(st.regs[2], bv64(20)), _any_r(st.regs[3], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"dbfse_{st.steps}")
            res = z3.BitVec(f"dbfse_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, slen)))
            st.regs[0] = res
            return
        if target == "mako_db_get_or_create_slot":
            slot_c = load_le(m0, db_reg.base + bv64(32), 8)
            obligations.append((
                f"db_gcs_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base,
                    _any_r(st.regs[1], bv64(20)), _any_r(st.regs[2], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"dbgcs_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"dbgcs_{st.steps}")
            res = z3.BitVec(f"dbgcs_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-14), z3.ULT(res, slot_c)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call {target} in db_statedb_spec")
    return handler


register_spec(ProofSpec(
    name="mako_db_get_or_create_account",
    setup=_setup_acc_op,
    precond=_pre_acc_op,
    call_handler=_make_db_call_handler(8),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-14),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(8), 8)),
    ),
))

register_spec(ProofSpec(
    name="mako_db_set_nonce",
    setup=_setup_acc_op,
    precond=_pre_acc_op,
    call_handler=_make_db_call_handler(4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))


def _setup_set_bal(st: SymState) -> None:
    _setup_acc_op(st)
    st.regions.append(MemRegion("bal", st.regs[2], bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_db_set_balance",
    setup=_setup_set_bal,
    precond=_pre_acc_op,
    call_handler=_make_db_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_db_warm_account",
    setup=_setup_acc_op,
    precond=_pre_acc_op,
    call_handler=_make_db_call_handler(4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-14)),
))


# ---------------------------------------------------------------------------
# 13..16. Bytecode store (find_code, put_code, get_code, set_account_code)
# ---------------------------------------------------------------------------
def _setup_find_code(st: SymState) -> None:
    db = st.regs[0]
    cp = load_le(st.mem.base, db + bv64(72), 8)
    cc = load_le(st.mem.base, db + bv64(80), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("codes", cp, cc << 6, writable=False),
        MemRegion("hash", st.regs[1], bv64(32), writable=False),
    ])


def _pre_find_code(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    cc = load_le(st.mem.base, db + bv64(80), 8)
    cl = load_le(st.mem.base, db + bv64(88), 8)
    return z3.And(z3.ULE(cc, _MAX_CAP), z3.ULE(cl, cc))


def _inv_fc(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    cp = load_le(e.mem.base, db + bv64(72), 8)
    cl = load_le(e.mem.base, db + bv64(88), 8)
    return z3.And(
        st.regs[19] == cp,
        st.regs[20] == cl,
        st.regs[21] == e.regs[1],
        z3.ULE(st.regs[22], cl),
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_db_find_code",
    setup=_setup_find_code,
    precond=_pre_find_code,
    loops=(
        LoopInvariant(
            label=".Ldfc_loop",
            invariant=_inv_fc,
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_db_call_handler(6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-13),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(88), 8)),
    ),
))


def _setup_put_code(st: SymState) -> None:
    db = st.regs[0]
    cp = load_le(st.mem.base, db + bv64(72), 8)
    cc = load_le(st.mem.base, db + bv64(80), 8)
    bp = load_le(st.mem.base, db + bv64(96), 8)
    bc = load_le(st.mem.base, db + bv64(104), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("codes", cp, cc << 6, writable=True),
        MemRegion("cbuf", bp, bc, writable=True),
        MemRegion("code", st.regs[1], st.regs[2], writable=False),
        MemRegion("out_hash", st.regs[3], bv64(32), writable=True),
    ])


def _pre_put_code(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    cc = load_le(st.mem.base, db + bv64(80), 8)
    cl = load_le(st.mem.base, db + bv64(88), 8)
    bc = load_le(st.mem.base, db + bv64(104), 8)
    bl = load_le(st.mem.base, db + bv64(112), 8)
    return z3.And(
        z3.ULE(cc, _MAX_CAP), z3.ULE(cl, cc),
        z3.ULE(bc, _MAX_CBUF), z3.ULE(bl, bc),
    )


register_spec(ProofSpec(
    name="mako_db_put_code",
    setup=_setup_put_code,
    precond=_pre_put_code,
    call_handler=_make_db_call_handler(14),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-4), r.regs[0] == bv64(-14),
    ),
))


def _setup_get_code(st: SymState) -> None:
    db = st.regs[0]
    cp = load_le(st.mem.base, db + bv64(72), 8)
    cc = load_le(st.mem.base, db + bv64(80), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("codes", cp, cc << 6, writable=False),
        MemRegion("hash", st.regs[1], bv64(32), writable=False),
        MemRegion("out_ptr", st.regs[2], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_get_code",
    setup=_setup_get_code,
    precond=_pre_find_code,
    call_handler=_make_db_call_handler(8),
))


def _setup_set_acc_code(st: SymState) -> None:
    _setup_acc_op(st)
    st.regions.append(MemRegion("code", st.regs[2], st.regs[3], writable=False))


register_spec(ProofSpec(
    name="mako_db_set_account_code",
    setup=_setup_set_acc_code,
    precond=_pre_acc_op,
    call_handler=_make_db_call_handler(6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-4), r.regs[0] == bv64(-14),
    ),
))


# ---------------------------------------------------------------------------
# 17..22. Storage slots (SLOAD/SSTORE) & Transient storage (TLOAD/TSTORE)
# ---------------------------------------------------------------------------
def _setup_fse(st: SymState) -> None:
    st.regions.extend([
        MemRegion("base", st.regs[0], st.regs[1] << 7, writable=False),
        MemRegion("addr", st.regs[2], bv64(20), writable=False),
        MemRegion("key", st.regs[3], bv64(32), writable=False),
    ])


def _inv_fse(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[1]),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_db_find_slot_entry",
    setup=_setup_fse,
    precond=lambda st: z3.ULE(st.regs[1], _MAX_CAP),
    loops=(
        LoopInvariant(
            label=".Ldfse_loop",
            invariant=_inv_fse,
            variant=lambda e, st: st.regs[20] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_db_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(-13), z3.ULT(r.regs[0], e.regs[1])),
))


def _setup_slot_op(st: SymState, has_arg3: bool = False, arg3_w: bool = False) -> None:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("slots", sp, sc << 7, writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
    ])
    if has_arg3:
        st.regions.append(MemRegion("val", st.regs[3], bv64(32), writable=arg3_w))


def _pre_slot_op(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    sl = load_le(st.mem.base, db + bv64(40), 8)
    return z3.And(
        z3.ULE(sc, _MAX_CAP), z3.ULE(sl, sc),
        _disjoint(db, _DB_SIZE, sp, sc << 7),
    )


register_spec(ProofSpec(
    name="mako_db_get_or_create_slot",
    setup=lambda st: _setup_slot_op(st),
    precond=_pre_slot_op,
    call_handler=_make_db_call_handler(10),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-14),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(32), 8)),
    ),
))

register_spec(ProofSpec(
    name="mako_db_sload",
    setup=lambda st: _setup_slot_op(st, has_arg3=True, arg3_w=True),
    precond=_pre_slot_op,
    call_handler=_make_db_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_db_sstore",
    setup=lambda st: _setup_slot_op(st, has_arg3=True, arg3_w=False),
    precond=_pre_slot_op,
    call_handler=_make_db_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))


def _setup_ts_op(st: SymState, val_w: bool) -> None:
    db = st.regs[0]
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=(not val_w)),
        MemRegion("tstore", tp, tc << 7, writable=(not val_w)),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=val_w),
    ])


def _pre_ts_op(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    tp = load_le(st.mem.base, db + bv64(48), 8)
    tc = load_le(st.mem.base, db + bv64(56), 8)
    tl = load_le(st.mem.base, db + bv64(64), 8)
    return z3.And(
        z3.ULE(tc, _MAX_CAP), z3.ULE(tl, tc),
        _disjoint(db, _DB_SIZE, tp, tc << 7),
    )


register_spec(ProofSpec(
    name="mako_db_tload",
    setup=lambda st: _setup_ts_op(st, val_w=True),
    precond=_pre_ts_op,
    call_handler=_make_db_call_handler(4),
))

register_spec(ProofSpec(
    name="mako_db_tstore",
    setup=lambda st: _setup_ts_op(st, val_w=False),
    precond=_pre_ts_op,
    call_handler=_make_db_call_handler(10),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))


# ---------------------------------------------------------------------------
# 23. mako_db_end_tx_reset (clears tstore_len & all EIP-2929 warm flags)
# ---------------------------------------------------------------------------
def _setup_etx(st: SymState) -> None:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accs", ap, ac << 7, writable=True),
        MemRegion("slots", sp, sc << 7, writable=True),
    ])


def _pre_etx(st: SymState) -> z3.BoolRef:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    al = load_le(st.mem.base, db + bv64(16), 8)
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    sl = load_le(st.mem.base, db + bv64(40), 8)
    return z3.And(
        z3.ULE(ac, _MAX_CAP), z3.ULE(al, ac),
        z3.ULE(sc, _MAX_CAP), z3.ULE(sl, sc),
        _disjoint(db, _DB_SIZE, ap, ac << 7),
        _disjoint(db, _DB_SIZE, sp, sc << 7),
        _disjoint(ap, ac << 7, sp, sc << 7),
    )


def _inv_etx_acc(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    ap = load_le(e.mem.base, db + bv64(0), 8)
    al = load_le(e.mem.base, db + bv64(16), 8)
    sp = load_le(e.mem.base, db + bv64(24), 8)
    sl = load_le(e.mem.base, db + bv64(40), 8)
    return z3.And(
        st.regs[0] == db,
        st.regs[1] == ap,
        st.regs[2] == al,
        z3.ULE(st.regs[3], al),
        load_le(st.mem, db + bv64(24), 8) == sp,
        load_le(st.mem, db + bv64(40), 8) == sl,
        load_le(st.mem, db + bv64(64), 8) == bv64(0),
    )


def _inv_etx_slot(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    sp = load_le(e.mem.base, db + bv64(24), 8)
    sl = load_le(e.mem.base, db + bv64(40), 8)
    return z3.And(
        st.regs[0] == db,
        st.regs[1] == sp,
        st.regs[2] == sl,
        z3.ULE(st.regs[3], sl),
        load_le(st.mem, db + bv64(64), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_db_end_tx_reset",
    setup=_setup_etx,
    precond=_pre_etx,
    loops=(
        LoopInvariant(
            label=".Ldet_acc",
            invariant=_inv_etx_acc,
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Ldet_slot",
            invariant=_inv_etx_slot,
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(1, 2, 3, 4, 5, 6),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(64), 8) == bv64(0),
))
