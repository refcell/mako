"""100% formal machine-code proofs for src/execution/db/kv.S (checksummed IoVtable WAL KV)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_KV_SIZE = bv64(4416)
_MAX_IDX = bv64(65536)
_MAX_WAL = bv64(1 << 30)
_Q_BEQ = z3.BitVec("_q_kv_beq", 64)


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
# 1. mako_kv_init & 2. mako_kv_bytes_eq (exact Skolemized equality proof)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_kv_init",
    setup=lambda st: st.regions.append(MemRegion("kv", st.regs[0], _KV_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
    ),
))


def _inv_beq(e: SymState, st: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.mem.eq_mem(e.mem),
        z3.Implies(
            z3.ULT(_Q_BEQ, st.regs[3]),
            z3.Select(m0, e.regs[0] + _Q_BEQ) == z3.Select(m0, e.regs[1] + _Q_BEQ),
        ),
    )


def _post_beq(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    eq_q = z3.Implies(
        z3.ULT(_Q_BEQ, e.regs[2]),
        z3.Select(m0, e.regs[0] + _Q_BEQ) == z3.Select(m0, e.regs[1] + _Q_BEQ),
    )
    ne_w = z3.And(
        z3.ULT(r.regs[3], e.regs[2]),
        z3.Select(m0, e.regs[0] + r.regs[3]) != z3.Select(m0, e.regs[1] + r.regs[3]),
    )
    return z3.And(
        r.mem.eq_mem(e.mem),
        z3.Or(
            z3.And(r.regs[0] == bv64(1), eq_q),
            z3.And(r.regs[0] == bv64(0), ne_w),
        ),
    )


register_spec(ProofSpec(
    name="mako_kv_bytes_eq",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Lkbe_loop",
            invariant=_inv_beq,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=False,
        ),
    ),
    postcond=_post_beq,
))


# ---------------------------------------------------------------------------
# 3..6. Index find, upsert, mark_del, and checksum64
# ---------------------------------------------------------------------------
def _setup_kv_idx(st: SymState, writable: bool = True) -> None:
    kv = st.regs[0]
    ip = load_le(st.mem.base, kv + bv64(8), 8)
    ic = load_le(st.mem.base, kv + bv64(16), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=writable),
        MemRegion("idx", ip, ic << 7, writable=writable),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_kv_idx(st: SymState) -> z3.BoolRef:
    kv = st.regs[0]
    ip = load_le(st.mem.base, kv + bv64(8), 8)
    ic = load_le(st.mem.base, kv + bv64(16), 8)
    il = load_le(st.mem.base, kv + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX), z3.ULE(il, ic),
        z3.ULE(st.regs[2], bv64(64)),
        _disjoint(kv, _KV_SIZE, ip, ic << 7),
        _disjoint(ip, ic << 7, st.regs[1], st.regs[2]),
    )


def _make_kv_call_handler(n_qwords: int):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        kv_reg = st.regions[0]
        m0 = z3.Array("mem_0", BV64, BV8)
        saved = _preserve_stack(st, n_qwords)
        stack_lo = st.stack_top - bv64(st.stack_limit)

        def _in_stk(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.And(z3.UGE(a, stack_lo), z3.ULE(a + sz, st.stack_top))

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_stk(a, sz), *[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(_in_stk(a, sz), *[_in_reg(a, sz, r) for r in st.regions if r.writable])

        if target == "mako_kv_bytes_eq":
            obligations.append((
                f"kv_beq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            clobber_caller_saved(st, f"kvbeq_{st.steps}")
            res = z3.BitVec(f"kvbeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_kv_index_find":
            il = load_le(m0, kv_reg.base + bv64(24), 8)
            obligations.append((
                f"kv_if_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == kv_reg.base,
                    z3.ULE(st.regs[2], bv64(64)),
                    _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            clobber_caller_saved(st, f"kvif_{st.steps}")
            res = z3.BitVec(f"kvif_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, il)))
            st.regs[0] = res
            return
        if target == "mako_trie_memcpy":
            obligations.append((
                f"kv_cpy_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvcpy_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvcpy_{st.steps}")
            st.regs[0] = st.regs[2]
            return
        if target == "mako_keccak256":
            obligations.append((
                f"kv_kec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvk_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvk_{st.steps}")
            return
        if target == "mako_kv_checksum64":
            obligations.append((
                f"kv_csum_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], st.regs[1])),
            ))
            clobber_caller_saved(st, f"kvcs_{st.steps}")
            return
        if target == "mako_io_disk_write":
            obligations.append((
                f"kv_dwr_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[2], st.regs[3])),
            ))
            st.mem = _restore_stack(z3.Array(f"kvdw_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvdw_{st.steps}")
            return
        if target == "mako_io_disk_read":
            obligations.append((
                f"kv_drd_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[2], st.regs[3])),
            ))
            st.mem = _restore_stack(z3.Array(f"kvdr_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvdr_{st.steps}")
            return
        if target == "mako_kv_append_wal":
            obligations.append((
                f"kv_aw_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == kv_reg.base,
                    z3.Or(st.regs[1] == bv64(1), st.regs[1] == bv64(2)),
                    _any_r(st.regs[2], st.regs[3]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvaw_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvaw_{st.steps}")
            res = z3.BitVec(f"kvaw_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULE(res, _MAX_WAL),
                res == bv64(-1), res == bv64(-4), res == bv64(-12),
            ))
            st.regs[0] = res
            return
        if target == "mako_kv_index_upsert":
            obligations.append((
                f"kv_up_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == kv_reg.base,
                    z3.ULE(st.regs[2], bv64(64)),
                    _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvup_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvup_{st.steps}")
            res = z3.BitVec(f"kvup_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-14)))
            st.regs[0] = res
            return
        if target == "mako_kv_index_mark_del":
            obligations.append((
                f"kv_md_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == kv_reg.base,
                    z3.ULE(st.regs[2], bv64(64)),
                    _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvmd_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvmd_{st.steps}")
            return
        if target == "mako_kv_validate_hdr":
            max_rem = st.regs[1]
            obligations.append((
                f"kv_vh_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], bv64(32))),
            ))
            hdr_p = st.regs[0]
            klen_v = z3.ZeroExt(32, load_le(st.mem.base, hdr_p + bv64(16), 4))
            vlen_v = z3.ZeroExt(32, load_le(st.mem.base, hdr_p + bv64(20), 4))
            clobber_caller_saved(st, f"kvvh_{st.steps}")
            res = z3.BitVec(f"kvvh_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(-1),
                z3.And(
                    res == klen_v + vlen_v,
                    z3.UGE(klen_v, bv64(1)), z3.ULE(klen_v, bv64(64)),
                    z3.ULE(vlen_v, bv64(4096)),
                    z3.ULE(res + bv64(32), max_rem),
                ),
            ))
            st.regs[0] = res
            return
        if target == "mako_kv_recover_one":
            obligations.append((
                f"kv_ro_0x{st.pc:x}",
                z3.Implies(pcond, st.regs[0] == kv_reg.base),
            ))
            st.mem = _restore_stack(z3.Array(f"kvro_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvro_{st.steps}")
            res = z3.BitVec(f"kvro_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == bv64(-14)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call {target} in db_kv_spec")
    return handler


def _inv_kif(e: SymState, st: SymState) -> z3.BoolRef:
    kv = e.regs[0]
    ip = load_le(e.mem.base, kv + bv64(8), 8)
    il = load_le(e.mem.base, kv + bv64(24), 8)
    return z3.And(
        st.regs[19] == ip,
        st.regs[20] == il,
        st.regs[21] == e.regs[1],
        st.regs[22] == e.regs[2],
        z3.ULE(st.regs[23], il),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_kv_index_find",
    setup=lambda st: _setup_kv_idx(st, writable=False),
    precond=_pre_kv_idx,
    loops=(
        LoopInvariant(
            label=".Lkif_loop",
            invariant=_inv_kif,
            variant=lambda e, st: st.regs[20] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_kv_call_handler(8),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-13),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(24), 8)),
    ),
))

register_spec(ProofSpec(
    name="mako_kv_index_upsert",
    setup=lambda st: _setup_kv_idx(st, writable=True),
    precond=_pre_kv_idx,
    call_handler=_make_kv_call_handler(14),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-14)),
))

register_spec(ProofSpec(
    name="mako_kv_index_mark_del",
    setup=lambda st: _setup_kv_idx(st, writable=True),
    precond=_pre_kv_idx,
    call_handler=_make_kv_call_handler(4),
))

register_spec(ProofSpec(
    name="mako_kv_checksum64",
    setup=lambda st: st.regions.append(MemRegion("data", st.regs[0], st.regs[1], writable=False)),
    call_handler=_make_kv_call_handler(2),
))


# ---------------------------------------------------------------------------
# 7..12. WAL append, put, delete, get, recover_one, recover
# ---------------------------------------------------------------------------
def _setup_append_wal(st: SymState) -> None:
    st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("val", st.regs[4], st.regs[5], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_kv_append_wal",
    setup=_setup_append_wal,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(32), 8), _MAX_WAL),
        _disjoint(st.regs[0], _KV_SIZE, st.regs[2], st.regs[3]),
        _disjoint(st.regs[0], _KV_SIZE, st.regs[4], st.regs[5]),
    ),
    call_handler=_make_kv_call_handler(12),
))


def _setup_kv_put(st: SymState) -> None:
    st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_kv_put",
    setup=_setup_kv_put,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[2], bv64(64)), z3.ULE(st.regs[4], bv64(4096)),
    ),
    call_handler=_make_kv_call_handler(8),
))


register_spec(ProofSpec(
    name="mako_kv_delete",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
    ]),
    precond=lambda st: z3.ULE(st.regs[2], bv64(64)),
    call_handler=_make_kv_call_handler(6),
))


def _setup_kv_get(st: SymState) -> None:
    _setup_kv_idx(st, writable=False)
    st.regions.append(MemRegion("out_val", st.regs[3], st.regs[4], writable=True))


register_spec(ProofSpec(
    name="mako_kv_get",
    setup=_setup_kv_get,
    precond=_pre_kv_idx,
    call_handler=_make_kv_call_handler(8),
))


def _post_vhdr(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.mem.base
    h = e.regs[0]
    magic = load_le(m0, h + bv64(8), 4)
    op = load_le(m0, h + bv64(12), 4)
    kl = z3.ZeroExt(32, load_le(m0, h + bv64(16), 4))
    vl = z3.ZeroExt(32, load_le(m0, h + bv64(20), 4))
    ok = z3.And(
        magic == z3.BitVecVal(0x4D4B5631, 32),
        z3.Or(op == z3.BitVecVal(1, 32), op == z3.BitVecVal(2, 32)),
        z3.UGE(kl, bv64(1)), z3.ULE(kl, bv64(64)),
        z3.ULE(vl, bv64(4096)),
        z3.ULE(kl + vl + bv64(32), e.regs[1]),
    )
    return z3.And(r.mem.eq_mem(e.mem), z3.If(ok, r.regs[0] == kl + vl, r.regs[0] == bv64(-1)))

register_spec(ProofSpec(
    name="mako_kv_validate_hdr",
    setup=lambda st: st.regions.append(MemRegion("hdr", st.regs[0], bv64(32), writable=False)),
    postcond=_post_vhdr,
))

register_spec(ProofSpec(
    name="mako_kv_recover_one",
    setup=lambda st: st.regions.append(MemRegion("kv", st.regs[0], _KV_SIZE, writable=True)),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], _MAX_WAL),
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(32), 8), st.regs[1]),
    ),
    call_handler=_make_kv_call_handler(12),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-14)),
))


def _inv_rec(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(st.regs[22], z3.LShR(e.regs[1], 5)),
        *_saved_frame(e, st, 48, (19, 20, 21, 22)),
    )


register_spec(ProofSpec(
    name="mako_kv_recover",
    setup=lambda st: st.regions.append(MemRegion("kv", st.regs[0], _KV_SIZE, writable=True)),
    precond=lambda st: z3.ULE(st.regs[1], _MAX_WAL),
    loops=(
        LoopInvariant(
            label=".Lkr_loop",
            invariant=_inv_rec,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_kv_call_handler(6),
))
