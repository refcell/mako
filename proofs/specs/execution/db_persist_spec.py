"""100% formal machine-code proofs for src/execution/db/persist.S (StateDB <-> KV checkpoints)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_KV_SIZE = bv64(4416)
_DB_SIZE = bv64(160)
_ACC_SIZE = bv64(128)
_SLOT_SIZE = bv64(128)
_CODE_SIZE = bv64(64)
_IDX_SIZE = bv64(128)
_VT_SIZE = bv64(128)
_MAX_TBL = bv64(1 << 16)
_MAX_BUF = bv64(1 << 24)
_KV_MAX_VAL = bv64(4096)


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


def _make_p_call_handler(n_qwords: int, save_cs_qwords: int = 0):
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

        if target == "mako_trie_memcpy":
            obligations.append((
                f"p_mc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"pmc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pmc_{st.steps}")
            return
        if target == "mako_u256_is_zero":
            obligations.append((
                f"p_u0_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], bv64(32))),
            ))
            clobber_caller_saved(st, f"pu0_{st.steps}")
            res = z3.BitVec(f"pu0_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_trie_eq32":
            obligations.append((
                f"p_eq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"peq_{st.steps}")
            res = z3.BitVec(f"peq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_kv_put":
            obligations.append((
                f"p_kp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_r(st.regs[3], st.regs[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"pkp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pkp_{st.steps}")
            res = z3.BitVec(f"pkp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_kv_delete":
            obligations.append((
                f"p_kd_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"pkd_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pkd_{st.steps}")
            res = z3.BitVec(f"pkd_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_kv_get":
            obligations.append((
                f"p_kg_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_w(st.regs[3], st.regs[4]),
                )),
            ))
            cap = st.regs[4]
            st.mem = _restore_stack(z3.Array(f"pkg_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pkg_{st.steps}")
            res = z3.BitVec(f"pkg_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, cap)))
            st.regs[0] = res
            return
        if target == "mako_io_disk_read":
            obligations.append((
                f"p_dr_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], _VT_SIZE), _any_w(st.regs[2], st.regs[3]),
                )),
            ))
            req = st.regs[3]
            st.mem = _restore_stack(z3.Array(f"pdr_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pdr_{st.steps}")
            res = z3.BitVec(f"pdr_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, req)))
            st.regs[0] = res
            return
        if target == "mako_db_get_or_create_account":
            obligations.append((
                f"p_gca_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE), _any_r(st.regs[1], bv64(20)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"pgca_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pgca_{st.steps}")
            res = z3.BitVec(f"pgca_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULT(res, _MAX_TBL)))
            st.regs[0] = res
            return
        if target == "mako_db_sstore":
            obligations.append((
                f"p_ss_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE),
                    _any_r(st.regs[1], bv64(20)),
                    _any_r(st.regs[2], bv64(32)),
                    _any_r(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"pss_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"pss_{st.steps}")
            res = z3.BitVec(f"pss_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_db_put_code":
            obligations.append((
                f"p_pc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_w(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ppc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ppc_{st.steps}")
            res = z3.BitVec(f"ppc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target in (
            "mako_db_persist_save_account",
            "mako_db_persist_save_slot",
            "mako_db_persist_save_code",
            "mako_db_persist_save_meta",
            "mako_db_persist_save_all_accounts",
            "mako_db_persist_save_all_slots",
            "mako_db_persist_save_all_codes",
            "mako_db_persist_load_account",
            "mako_db_persist_load_slot",
            "mako_db_persist_load_code",
            "mako_db_persist_load_entry",
        ):
            if target == "mako_db_persist_save_account":
                chk = z3.And(_any_w(st.regs[0], _KV_SIZE), _any_r(st.regs[1], _ACC_SIZE))
            elif target == "mako_db_persist_save_slot":
                chk = z3.And(_any_w(st.regs[0], _KV_SIZE), _any_r(st.regs[1], _SLOT_SIZE))
            elif target == "mako_db_persist_save_code":
                chk = z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], _CODE_SIZE),
                    _any_r(st.regs[2], st.regs[3]),
                )
            elif target == "mako_db_persist_save_meta":
                chk = z3.And(_any_w(st.regs[0], _KV_SIZE), _any_r(st.regs[2], bv64(32)))
            elif target in (
                "mako_db_persist_save_all_accounts",
                "mako_db_persist_save_all_slots",
                "mako_db_persist_save_all_codes",
            ):
                chk = z3.And(_any_w(st.regs[0], _KV_SIZE), _any_r(st.regs[1], _DB_SIZE))
            elif target in ("mako_db_persist_load_account", "mako_db_persist_load_slot"):
                chk = z3.And(
                    _any_r(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], _IDX_SIZE),
                    _any_w(st.regs[2], _DB_SIZE),
                )
            else:
                chk = z3.And(
                    _any_r(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], _IDX_SIZE),
                    _any_w(st.regs[2], _DB_SIZE),
                    _any_w(st.regs[3], _KV_MAX_VAL),
                )
            obligations.append((f"p_sub_0x{st.pc:x}", z3.Implies(pcond, chk)))
            st.mem = _restore_stack(z3.Array(f"psub_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"psub_{st.steps}")
            res = z3.BitVec(f"psub_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target {target!r}")

    return handler


# 1. mako_db_persist_save_account
register_spec(ProofSpec(
    name="mako_db_persist_save_account",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("acc", st.regs[1], _ACC_SIZE, writable=False),
    ]),
    call_handler=_make_p_call_handler(24, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 2. mako_db_persist_save_slot
register_spec(ProofSpec(
    name="mako_db_persist_save_slot",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("slot", st.regs[1], _SLOT_SIZE, writable=False),
    ]),
    call_handler=_make_p_call_handler(14, save_cs_qwords=4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 3. mako_db_persist_save_code
register_spec(ProofSpec(
    name="mako_db_persist_save_code",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("ce", st.regs[1], _CODE_SIZE, writable=False),
        MemRegion("cbuf", st.regs[2], st.regs[3], writable=False),
    ]),
    precond=lambda st: z3.ULE(st.regs[3], _MAX_BUF),
    call_handler=_make_p_call_handler(12, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 4. mako_db_persist_save_meta
register_spec(ProofSpec(
    name="mako_db_persist_save_meta",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("root", st.regs[2], bv64(32), writable=False),
    ]),
    call_handler=_make_p_call_handler(12, save_cs_qwords=4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 5. mako_db_persist_load_meta
register_spec(ProofSpec(
    name="mako_db_persist_load_meta",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=False),
        MemRegion("blk", st.regs[1], bv64(8), writable=True),
        MemRegion("root", st.regs[2], bv64(32), writable=True),
    ]),
    call_handler=_make_p_call_handler(12, save_cs_qwords=4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 6. mako_db_persist_save_all_accounts
def _setup_psaa(st: SymState) -> None:
    db = st.regs[1]
    ap = load_le(st.mem.base, db + bv64(0), 8)
    al = load_le(st.mem.base, db + bv64(16), 8)
    st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("accs", ap, al << 7, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_persist_save_all_accounts",
    setup=_setup_psaa,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[1] + bv64(16), 8), _MAX_TBL),
    call_handler=_make_p_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lpsaa_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[1] + bv64(0), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[1] + bv64(16), 8),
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
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 7. mako_db_persist_save_all_slots
def _setup_psas(st: SymState) -> None:
    db = st.regs[1]
    sp_p = load_le(st.mem.base, db + bv64(24), 8)
    sl = load_le(st.mem.base, db + bv64(40), 8)
    st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("slots", sp_p, sl << 7, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_persist_save_all_slots",
    setup=_setup_psas,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[1] + bv64(40), 8), _MAX_TBL),
    call_handler=_make_p_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lpsas_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[1] + bv64(24), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[1] + bv64(40), 8),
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
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 8. mako_db_persist_save_all_codes
def _setup_psac(st: SymState) -> None:
    db = st.regs[1]
    cp = load_le(st.mem.base, db + bv64(72), 8)
    cl = load_le(st.mem.base, db + bv64(88), 8)
    cb = load_le(st.mem.base, db + bv64(96), 8)
    cbl = load_le(st.mem.base, db + bv64(112), 8)
    st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("db", db, _DB_SIZE, writable=False),
        MemRegion("codes", cp, cl << 6, writable=False),
        MemRegion("cbuf", cb, cbl, writable=False),
    ])


def _pre_psac(st: SymState) -> z3.BoolRef:
    db = st.regs[1]
    cl = load_le(st.mem.base, db + bv64(88), 8)
    cbl = load_le(st.mem.base, db + bv64(112), 8)
    return z3.And(z3.ULE(cl, _MAX_TBL), z3.ULE(cbl, _MAX_BUF))


register_spec(ProofSpec(
    name="mako_db_persist_save_all_codes",
    setup=_setup_psac,
    precond=_pre_psac,
    call_handler=_make_p_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lpsac_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == load_le(e.mem.base, e.regs[1] + bv64(72), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[1] + bv64(88), 8),
                st.regs[22] == load_le(e.mem.base, e.regs[1] + bv64(96), 8),
                st.regs[23] == load_le(e.mem.base, e.regs[1] + bv64(112), 8),
                z3.ULE(st.regs[24], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[24],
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

# 9. mako_db_checkpoint_save
register_spec(ProofSpec(
    name="mako_db_checkpoint_save",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("db", st.regs[1], _DB_SIZE, writable=False),
        MemRegion("root", st.regs[3], bv64(32), writable=False),
    ]),
    call_handler=_make_p_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 10. mako_db_persist_load_account
def _setup_pla(st: SymState) -> None:
    kv, db = st.regs[0], st.regs[2]
    vt = load_le(st.mem.base, kv + bv64(0), 8)
    ap = load_le(st.mem.base, db + bv64(0), 8)
    ac = load_le(st.mem.base, db + bv64(8), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=False),
        MemRegion("vt", vt, _VT_SIZE, writable=False),
        MemRegion("ent", st.regs[1], _IDX_SIZE, writable=False),
        MemRegion("db", db, _DB_SIZE, writable=True),
        MemRegion("accs", ap, ac << 7, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_persist_load_account",
    setup=_setup_pla,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[2] + bv64(8), 8), _MAX_TBL),
    call_handler=_make_p_call_handler(22, save_cs_qwords=8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 11. mako_db_persist_load_slot
def _setup_pls(st: SymState) -> None:
    kv = st.regs[0]
    vt = load_le(st.mem.base, kv + bv64(0), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=False),
        MemRegion("vt", vt, _VT_SIZE, writable=False),
        MemRegion("ent", st.regs[1], _IDX_SIZE, writable=False),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_persist_load_slot",
    setup=_setup_pls,
    call_handler=_make_p_call_handler(10, save_cs_qwords=4),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 12. mako_db_persist_load_code
def _setup_plc(st: SymState) -> None:
    kv = st.regs[0]
    vt = load_le(st.mem.base, kv + bv64(0), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=False),
        MemRegion("vt", vt, _VT_SIZE, writable=False),
        MemRegion("ent", st.regs[1], _IDX_SIZE, writable=False),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=True),
        MemRegion("scratch", st.regs[3], _KV_MAX_VAL, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_persist_load_code",
    setup=_setup_plc,
    call_handler=_make_p_call_handler(12, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 13. mako_db_persist_load_entry
register_spec(ProofSpec(
    name="mako_db_persist_load_entry",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=False),
        MemRegion("ent", st.regs[1], _IDX_SIZE, writable=False),
        MemRegion("db", st.regs[2], _DB_SIZE, writable=True),
        MemRegion("scratch", st.regs[3], _KV_MAX_VAL, writable=True),
    ]),
    call_handler=_make_p_call_handler(2),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 14. mako_db_checkpoint_load
def _setup_cl(st: SymState) -> None:
    kv = st.regs[0]
    ip = load_le(st.mem.base, kv + bv64(8), 8)
    il = load_le(st.mem.base, kv + bv64(24), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=False),
        MemRegion("idx", ip, il << 7, writable=False),
        MemRegion("db", st.regs[1], _DB_SIZE, writable=True),
        MemRegion("scratch", st.regs[2], _KV_MAX_VAL, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_db_checkpoint_load",
    setup=_setup_cl,
    precond=lambda st: z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(24), 8), _MAX_TBL),
    call_handler=_make_p_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lcl_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == load_le(e.mem.base, e.regs[0] + bv64(8), 8),
                st.regs[23] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda e, st: st.regs[23] - st.regs[24],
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
