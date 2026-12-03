"""100% formal machine-code proofs for src/execution/db/evm_host.S (StateDB <-> EvmHostVtable)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_HOST_SIZE = bv64(64)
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


def _setup_host_db(st: SymState) -> None:
    ctx = st.regs[0]
    db = load_le(st.mem.base, ctx + bv64(0), 8)
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    st.regions.extend([
        MemRegion("ctx", ctx, _HOST_SIZE, writable=True),
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accts", ap, ac << 7, writable=True),
        MemRegion("slots", sp, sc << 7, writable=True),
    ])


def _pre_host_db(st: SymState) -> z3.BoolRef:
    ctx = st.regs[0]
    db = load_le(st.mem.base, ctx + bv64(0), 8)
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    al = load_le(st.mem.base, db + bv64(16), 8)
    sp = load_le(st.mem.base, db + bv64(24), 8)
    sc = load_le(st.mem.base, db + bv64(32), 8)
    sl = load_le(st.mem.base, db + bv64(40), 8)
    return z3.And(
        z3.ULE(ac, _MAX_CAP), z3.ULE(al, ac),
        z3.ULE(sc, _MAX_CAP), z3.ULE(sl, sc),
        _disjoint(ctx, _HOST_SIZE, db, _DB_SIZE),
        _disjoint(db, _DB_SIZE, ap, ac << 7),
        _disjoint(db, _DB_SIZE, sp, sc << 7),
        _disjoint(ap, ac << 7, sp, sc << 7),
    )


def _make_eh_handler(n_qwords: int, db_reg_idx: int = 1):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        db_reg = st.regions[db_reg_idx]
        m0 = z3.Array("mem_0", BV64, BV8)
        saved = _preserve_stack(st, n_qwords)
        stk = MemRegion("stk", st.sp, bv64(n_qwords * 8), writable=True)
        all_r = list(st.regions) + [stk]

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in all_r])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in all_r if r.writable])

        if target in ("mako_db_copy32", "mako_db_copy20"):
            sz = bv64(32 if target.endswith("32") else 20)
            obligations.append((
                f"eh_cp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(_any_w(st.regs[0], sz), _any_r(st.regs[1], sz))),
            ))
            st.mem = _restore_stack(z3.Array(f"ehcp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehcp_{st.steps}")
            return
        if target in ("mako_db_addr_eq", "mako_u256_is_zero", "mako_db_account_is_empty"):
            clobber_caller_saved(st, f"ehb_{st.steps}")
            r = z3.BitVec(f"ehb_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return
        if target == "mako_u256_add":
            obligations.append((
                f"eh_add_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)),
                    _any_r(st.regs[1], bv64(32)),
                    _any_r(st.regs[2], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ehadd_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehadd_{st.steps}")
            return
        if target == "mako_keccak256":
            obligations.append((
                f"eh_k_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ehk_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehk_{st.steps}")
            return
        if target == "mako_evm_copy_padded":
            obligations.append((
                f"eh_ecp_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], st.regs[4])),
            ))
            st.mem = _restore_stack(z3.Array(f"ehecp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehecp_{st.steps}")
            return
        if target == "mako_db_tload":
            obligations.append((
                f"eh_tl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_w(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ehtl_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehtl_{st.steps}")
            return
        if target == "mako_db_j_ensure_slot":
            sc = load_le(m0, db_reg.base + bv64(32), 8)
            obligations.append((
                f"eh_es_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == db_reg.base),
            ))
            st.mem = _restore_stack(z3.Array(f"ehes_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehes_{st.steps}")
            r = z3.BitVec(f"ehes_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(-14), z3.ULT(r, sc)))
            st.regs[0] = r
            return
        if target == "mako_db_find_account":
            ac = load_le(m0, db_reg.base + bv64(8), 8)
            obligations.append((
                f"eh_fa_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == db_reg.base),
            ))
            clobber_caller_saved(st, f"ehfa_{st.steps}")
            r = z3.BitVec(f"ehfa_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(-13), z3.ULT(r, ac)))
            st.regs[0] = r
            return
        if target == "mako_db_j_warm_account":
            obligations.append((
                f"eh_wa_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == db_reg.base),
            ))
            st.mem = _restore_stack(z3.Array(f"ehwa_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehwa_{st.steps}")
            r = z3.BitVec(f"ehwa_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64(-14)))
            st.regs[0] = r
            return
        if target == "mako_db_get_code":
            obligations.append((
                f"eh_gc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == db_reg.base, _any_w(st.regs[2], bv64(8)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ehgc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehgc_{st.steps}")
            r = z3.BitVec(f"ehgc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(-13), z3.ULE(r, bv64(24576))))
            st.regs[0] = r
            return
        if target == "mako_db_journal_push_u64":
            obligations.append((
                f"eh_jp_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == db_reg.base),
            ))
            st.mem = _restore_stack(z3.Array(f"ehjp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehjp_{st.steps}")
            r = z3.BitVec(f"ehjp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(-14)))
            st.regs[0] = r
            return
        if target in (
            "mako_db_j_sstore",
            "mako_db_j_tstore",
            "mako_db_j_set_balance",
            "mako_db_j_selfdestruct",
            "mako_db_host_transfer_all",
        ):
            obligations.append((
                f"eh_mut_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == db_reg.base),
            ))
            st.mem = _restore_stack(z3.Array(f"ehmut_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ehmut_{st.steps}")
            r = z3.BitVec(f"ehmut_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(-14), r == bv64(-13)))
            st.regs[0] = r
            return
        raise AssertionError(f"unexpected call {target} in db_evm_host_spec")
    return handler


# 1. mako_db_host_init
register_spec(ProofSpec(
    name="mako_db_host_init",
    setup=lambda st: st.regions.append(MemRegion("ctx", st.regs[0], _HOST_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[3],
    ),
))

# 2. mako_db_host_sload
register_spec(ProofSpec(
    name="mako_db_host_sload",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("key", st.regs[2], bv64(32), writable=False),
            MemRegion("val_out", st.regs[3], bv64(32), writable=True),
            MemRegion("cold_out", st.regs[4], bv64(8), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(10),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

# 3. mako_db_host_sstore
register_spec(ProofSpec(
    name="mako_db_host_sstore",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("key", st.regs[2], bv64(32), writable=False),
            MemRegion("new_val", st.regs[3], bv64(32), writable=False),
            MemRegion("info", st.regs[4], bv64(72), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(12),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-14), r.regs[0] == bv64(-13),
    ),
))

# 4. mako_db_host_tload & 5. mako_db_host_tstore
register_spec(ProofSpec(
    name="mako_db_host_tload",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("key", st.regs[2], bv64(32), writable=False),
            MemRegion("out", st.regs[3], bv64(32), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(2),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

register_spec(ProofSpec(
    name="mako_db_host_tstore",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("key", st.regs[2], bv64(32), writable=False),
            MemRegion("val", st.regs[3], bv64(32), writable=False),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(2),
))

# 6. mako_db_host_warm_account
register_spec(ProofSpec(
    name="mako_db_host_warm_account",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("cold_out", st.regs[2], bv64(8), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

# 7..10. balance, extcodesize, extcodehash, extcodecopy
for _fn, _out_sz in (
    ("mako_db_host_balance", 32),
    ("mako_db_host_extcodesize", 8),
    ("mako_db_host_extcodehash", 32),
):
    register_spec(ProofSpec(
        name=_fn,
        setup=lambda st, sz=_out_sz: (
            _setup_host_db(st),
            st.regions.extend([
                MemRegion("addr", st.regs[1], bv64(20), writable=False),
                MemRegion("out", st.regs[2], bv64(sz), writable=True),
                MemRegion("cold_out", st.regs[3], bv64(8), writable=True),
            ]),
        ),
        precond=_pre_host_db,
        call_handler=_make_eh_handler(10),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
    ))

register_spec(ProofSpec(
    name="mako_db_host_extcodecopy",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("dst", st.regs[2], st.regs[4], writable=True),
            MemRegion("cold_out", st.regs[5], bv64(8), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(10),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

# 11. mako_db_host_account_load
register_spec(ProofSpec(
    name="mako_db_host_account_load",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("info", st.regs[2], bv64(80), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(10),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

# 12. mako_db_host_blockhash
def _setup_bh(st: SymState) -> None:
    bh = load_le(st.mem.base, st.regs[0] + bv64(16), 8)
    st.regions.extend([
        MemRegion("ctx", st.regs[0], _HOST_SIZE, writable=False),
        MemRegion("bhashes", bh, bv64(256 * 32), writable=False),
        MemRegion("out", st.regs[2], bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_host_blockhash",
    setup=_setup_bh,
    precond=lambda st: _disjoint(
        load_le(st.mem.base, st.regs[0] + bv64(16), 8), bv64(256 * 32), st.regs[2], bv64(32)
    ),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

# 13. mako_db_host_log
register_spec(ProofSpec(
    name="mako_db_host_log",
    setup=lambda st: st.regions.append(MemRegion("ctx", st.regs[0], _HOST_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8)
        == load_le(e.mem.base, e.regs[0] + bv64(8), 8) + bv64(1),
    ),
))

# 14. mako_db_host_keccak256
register_spec(ProofSpec(
    name="mako_db_host_keccak256",
    setup=lambda st: st.regions.extend([
        MemRegion("ctx", st.regs[0], _HOST_SIZE, writable=False),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
        MemRegion("out", st.regs[3], bv64(32), writable=True),
    ]),
    call_handler=_make_eh_handler(2, db_reg_idx=0),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

# 15. mako_db_host_transfer_all
def _setup_ta(st: SymState) -> None:
    db = st.regs[0]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accts", ap, ac << 7, writable=True),
        MemRegion("from", st.regs[1], bv64(20), writable=False),
        MemRegion("to", st.regs[2], bv64(20), writable=False),
        MemRegion("amt", st.regs[3], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_host_transfer_all",
    setup=_setup_ta,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(8), 8), _MAX_CAP),
        _disjoint(
            st.regs[0], _DB_SIZE,
            load_le(st.mem.base, st.regs[0] + bv64(0), 8),
            load_le(st.mem.base, st.regs[0] + bv64(8), 8) << 7,
        ),
    ),
    call_handler=_make_eh_handler(18, db_reg_idx=0),
))

# 16. mako_db_host_selfdestruct
register_spec(ProofSpec(
    name="mako_db_host_selfdestruct",
    setup=lambda st: (
        _setup_host_db(st),
        st.regions.extend([
            MemRegion("addr", st.regs[1], bv64(20), writable=False),
            MemRegion("benef", st.regs[2], bv64(20), writable=False),
            MemRegion("info", st.regs[3], bv64(32), writable=True),
        ]),
    ),
    precond=_pre_host_db,
    call_handler=_make_eh_handler(18),
))

# 17. mako_db_host_unsupported & 18. mako_db_host_fill_vtable
register_spec(ProofSpec(
    name="mako_db_host_unsupported",
    postcond=lambda e, r: r.regs[0] == bv64(-16),
))

register_spec(ProofSpec(
    name="mako_db_host_fill_vtable",
    setup=lambda st: st.regions.append(MemRegion("vt", st.regs[0], bv64(128), writable=True)),
))
