"""100% formal machine-code proofs for src/execution/db/kv_compact.S (WAL compaction)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_KV_SIZE = bv64(4416)
_MAX_IDX = bv64(65536)
_MAX_REC_BYTES = bv64(4192)  # 32 + 64 + 4096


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


def _setup_one_kv(st: SymState) -> None:
    kv = st.regs[0]
    ip = load_le(st.mem.base, kv + bv64(8), 8)
    ic = load_le(st.mem.base, kv + bv64(16), 8)
    st.regions.extend([
        MemRegion("kv", kv, _KV_SIZE, writable=False),
        MemRegion("idx", ip, ic << 7, writable=False),
    ])


def _pre_one_kv(st: SymState) -> z3.BoolRef:
    kv = st.regs[0]
    ip = load_le(st.mem.base, kv + bv64(8), 8)
    ic = load_le(st.mem.base, kv + bv64(16), 8)
    il = load_le(st.mem.base, kv + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX),
        z3.ULE(il, ic),
        _disjoint(kv, _KV_SIZE, ip, ic << 7),
    )


# ---------------------------------------------------------------------------
# 1. mako_kv_live_count & 2. mako_kv_live_wal_bytes & 3. mako_kv_dead_bytes
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_kv_live_count",
    setup=_setup_one_kv,
    precond=_pre_one_kv,
    loops=(
        LoopInvariant(
            label=".Lklc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[1] == load_le(e.mem.base, e.regs[0] + bv64(8), 8),
                st.regs[2] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[3], st.regs[2]),
                z3.ULE(st.regs[0], st.regs[3]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(0, 3, 4, 5),
            havoc_mem=False,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(24), 8)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_kv_live_wal_bytes",
    setup=_setup_one_kv,
    precond=_pre_one_kv,
    loops=(
        LoopInvariant(
            label=".Lklb_loop",
            invariant=lambda e, st: z3.And(
                st.regs[1] == load_le(e.mem.base, e.regs[0] + bv64(8), 8),
                st.regs[2] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[3], st.regs[2]),
                z3.ULE(st.regs[0], st.regs[3] * _MAX_REC_BYTES),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(0, 3, 4, 5, 6, 7),
            havoc_mem=False,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(24), 8) * _MAX_REC_BYTES),
        r.mem.eq_mem(e.mem),
    ),
))


def _call_dead_bytes(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_kv_live_wal_bytes":
        obligations.append((
            f"kdb_lwb_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[0] == st.regions[0].base),
        ))
        clobber_caller_saved(st, f"kdblwb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target!r}")


register_spec(ProofSpec(
    name="mako_kv_dead_bytes",
    setup=_setup_one_kv,
    precond=_pre_one_kv,
    call_handler=_call_dead_bytes,
    postcond=lambda e, r: z3.ULE(
        r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(32), 8)
    ),
))


# ---------------------------------------------------------------------------
# 4. mako_kv_compact_entry & 5. mako_kv_compact
# ---------------------------------------------------------------------------
def _make_compact_call_handler(n_qwords: int, dst_idx: int, src_idx: int = 0):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        src_reg = st.regions[src_idx]
        dst_reg = st.regions[dst_idx]
        saved = _preserve_stack(st, n_qwords)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions if r.writable])

        if target == "mako_io_disk_read":
            obligations.append((
                f"kvc_dr_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[2], st.regs[3])),
            ))
            st.mem = _restore_stack(z3.Array(f"kvcdr_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvcdr_{st.steps}")
            return
        if target == "mako_kv_put":
            obligations.append((
                f"kvc_put_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == dst_reg.base,
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(64)),
                    z3.ULE(st.regs[4], bv64(4096)),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_r(st.regs[3], st.regs[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvcput_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvcput_{st.steps}")
            res = z3.BitVec(f"kvcput_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_kv_compact_entry":
            obligations.append((
                f"kvc_ce_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == src_reg.base,
                    st.regs[2] == dst_reg.base,
                    _any_w(st.regs[3], st.regs[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kvcce_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kvcce_{st.steps}")
            res = z3.BitVec(f"kvcce_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(1), res < bv64(0)
            ))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target {target!r}")

    return handler


def _setup_compact_entry(st: SymState) -> None:
    src = st.regs[0]
    ip = load_le(st.mem.base, src + bv64(8), 8)
    ic = load_le(st.mem.base, src + bv64(16), 8)
    st.regions.extend([
        MemRegion("src", src, _KV_SIZE, writable=False),
        MemRegion("src_idx", ip, ic << 7, writable=False),
        MemRegion("dst", st.regs[2], _KV_SIZE, writable=True),
        MemRegion("vbuf", st.regs[3], st.regs[4], writable=True),
    ])


def _pre_compact_entry(st: SymState) -> z3.BoolRef:
    src = st.regs[0]
    ip = load_le(st.mem.base, src + bv64(8), 8)
    ic = load_le(st.mem.base, src + bv64(16), 8)
    il = load_le(st.mem.base, src + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX),
        z3.ULE(il, ic),
        z3.ULE(st.regs[4], bv64(65536)),
        _disjoint(src, _KV_SIZE, ip, ic << 7),
        _disjoint(src, _KV_SIZE, st.regs[2], _KV_SIZE),
        _disjoint(ip, ic << 7, st.regs[2], _KV_SIZE),
        _disjoint(ip, ic << 7, st.regs[3], st.regs[4]),
    )


register_spec(ProofSpec(
    name="mako_kv_compact_entry",
    setup=_setup_compact_entry,
    precond=_pre_compact_entry,
    call_handler=_make_compact_call_handler(n_qwords=10, dst_idx=2),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0)
    ),
))


def _setup_compact(st: SymState) -> None:
    src = st.regs[0]
    ip = load_le(st.mem.base, src + bv64(8), 8)
    ic = load_le(st.mem.base, src + bv64(16), 8)
    st.regions.extend([
        MemRegion("src", src, _KV_SIZE, writable=False),
        MemRegion("src_idx", ip, ic << 7, writable=False),
        MemRegion("dst", st.regs[1], _KV_SIZE, writable=True),
        MemRegion("vbuf", st.regs[2], st.regs[3], writable=True),
    ])


def _pre_compact(st: SymState) -> z3.BoolRef:
    src = st.regs[0]
    ip = load_le(st.mem.base, src + bv64(8), 8)
    ic = load_le(st.mem.base, src + bv64(16), 8)
    il = load_le(st.mem.base, src + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX),
        z3.ULE(il, ic),
        z3.ULE(st.regs[3], bv64(65536)),
        _disjoint(src, _KV_SIZE, ip, ic << 7),
        _disjoint(src, _KV_SIZE, st.regs[1], _KV_SIZE),
    )


register_spec(ProofSpec(
    name="mako_kv_compact",
    setup=_setup_compact,
    precond=_pre_compact,
    call_handler=_make_compact_call_handler(n_qwords=10, dst_idx=2),
    loops=(
        LoopInvariant(
            label=".Lkc_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[24], st.regs[23]),
                z3.ULE(st.regs[25], st.regs[24]),
            ),
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 25, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] < bv64(0),
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(24), 8)),
    ),
))


# ---------------------------------------------------------------------------
# 6. mako_kv_entry_eq_in & 7. mako_kv_verify_eq
# ---------------------------------------------------------------------------
def _make_eq_call_handler(n_qwords: int, b_idx: int):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        a_reg = st.regions[0]
        b_reg = st.regions[b_idx]
        saved = _preserve_stack(st, n_qwords)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions if r.writable])

        if target == "mako_kv_get":
            obligations.append((
                f"kve_get_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.Or(st.regs[0] == a_reg.base, st.regs[0] == b_reg.base),
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(64)),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_w(st.regs[3], st.regs[4]),
                )),
            ))
            cap = st.regs[4]
            st.mem = _restore_stack(z3.Array(f"kveget_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kveget_{st.steps}")
            res = z3.BitVec(f"kveget_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, cap)))
            st.regs[0] = res
            return
        if target == "mako_kv_bytes_eq":
            obligations.append((
                f"kve_beq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            clobber_caller_saved(st, f"kvebeq_{st.steps}")
            res = z3.BitVec(f"kvebeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_kv_live_count":
            obligations.append((
                f"kve_lc_0x{st.pc:x}",
                z3.Implies(pcond, z3.Or(st.regs[0] == a_reg.base, st.regs[0] == b_reg.base)),
            ))
            clobber_caller_saved(st, f"kvelc_{st.steps}")
            return
        if target == "mako_kv_entry_eq_in":
            obligations.append((
                f"kve_eei_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == a_reg.base,
                    st.regs[2] == b_reg.base,
                    _any_w(st.regs[3], st.regs[5]),
                    _any_w(st.regs[4], st.regs[5]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"kveeei_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kveeei_{st.steps}")
            res = z3.BitVec(f"kveeei_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(1), res < bv64(0)
            ))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target {target!r}")

    return handler


def _setup_entry_eq(st: SymState) -> None:
    a = st.regs[0]
    ip = load_le(st.mem.base, a + bv64(8), 8)
    ic = load_le(st.mem.base, a + bv64(16), 8)
    st.regions.extend([
        MemRegion("a", a, _KV_SIZE, writable=False),
        MemRegion("a_idx", ip, ic << 7, writable=False),
        MemRegion("b", st.regs[2], _KV_SIZE, writable=False),
        MemRegion("buf_a", st.regs[3], st.regs[5], writable=True),
        MemRegion("buf_b", st.regs[4], st.regs[5], writable=True),
    ])


def _pre_entry_eq(st: SymState) -> z3.BoolRef:
    a = st.regs[0]
    ip = load_le(st.mem.base, a + bv64(8), 8)
    ic = load_le(st.mem.base, a + bv64(16), 8)
    il = load_le(st.mem.base, a + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX),
        z3.ULE(il, ic),
        z3.ULE(st.regs[5], bv64(65536)),
        _disjoint(a, _KV_SIZE, ip, ic << 7),
        _disjoint(ip, ic << 7, st.regs[3], st.regs[5]),
        _disjoint(ip, ic << 7, st.regs[4], st.regs[5]),
    )


register_spec(ProofSpec(
    name="mako_kv_entry_eq_in",
    setup=_setup_entry_eq,
    precond=_pre_entry_eq,
    call_handler=_make_eq_call_handler(n_qwords=10, b_idx=2),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0)
    ),
))


def _setup_verify_eq(st: SymState) -> None:
    a = st.regs[0]
    ip = load_le(st.mem.base, a + bv64(8), 8)
    ic = load_le(st.mem.base, a + bv64(16), 8)
    st.regions.extend([
        MemRegion("a", a, _KV_SIZE, writable=False),
        MemRegion("a_idx", ip, ic << 7, writable=False),
        MemRegion("b", st.regs[1], _KV_SIZE, writable=False),
        MemRegion("buf_a", st.regs[2], st.regs[4], writable=True),
        MemRegion("buf_b", st.regs[3], st.regs[4], writable=True),
    ])


def _pre_verify_eq(st: SymState) -> z3.BoolRef:
    a = st.regs[0]
    ip = load_le(st.mem.base, a + bv64(8), 8)
    ic = load_le(st.mem.base, a + bv64(16), 8)
    il = load_le(st.mem.base, a + bv64(24), 8)
    return z3.And(
        z3.ULE(ic, _MAX_IDX),
        z3.ULE(il, ic),
        z3.ULE(st.regs[4], bv64(65536)),
        _disjoint(a, _KV_SIZE, ip, ic << 7),
    )


register_spec(ProofSpec(
    name="mako_kv_verify_eq",
    setup=_setup_verify_eq,
    precond=_pre_verify_eq,
    call_handler=_make_eq_call_handler(n_qwords=10, b_idx=2),
    loops=(
        LoopInvariant(
            label=".Lkve_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == load_le(e.mem.base, e.regs[0] + bv64(24), 8),
                z3.ULE(st.regs[25], st.regs[24]),
            ),
            variant=lambda e, st: st.regs[24] - st.regs[25],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 25, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0)
    ),
))
