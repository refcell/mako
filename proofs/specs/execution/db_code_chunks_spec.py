"""100% formal machine-code proofs for src/execution/db/code_chunks.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_KV_SIZE = bv64(4416)
_DB_SIZE = bv64(160)
_MAX_CODE = bv64(24576)
_MAX_CHUNK = bv64(4096)
_MAX_CHUNKS = bv64(6)
_MAX_TBL = bv64(1 << 16)
_MAX_CBUF = bv64(1 << 24)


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


def _chunk_cnt_expr(clen: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(clen == bv64(0), bv64(0), z3.LShR(clen + bv64(4095), 12))


def _make_cc_call_handler(n_qwords: int, save_cs_qwords: int = 0):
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

        if target == "mako_db_code_chunk_count":
            clen = st.regs[0]
            clobber_caller_saved(st, f"cccnt_{st.steps}")
            st.regs[0] = _chunk_cnt_expr(clen)
            return

        if target == "mako_db_copy32":
            obligations.append((
                f"cc_c32_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccc32_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccc32_{st.steps}")
            return

        if target == "mako_kv_put":
            obligations.append((
                f"cc_kvp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(64)),
                    z3.ULE(st.regs[4], _MAX_CHUNK),
                    _any_r(st.regs[3], st.regs[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"cckvp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cckvp_{st.steps}")
            rc = z3.BitVec(f"cckvp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_kv_get":
            cap = st.regs[4]
            obligations.append((
                f"cc_kvg_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(64)),
                    _any_w(st.regs[3], cap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"cckvg_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cckvg_{st.steps}")
            rc = z3.BitVec(f"cckvg_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, cap)))
            st.regs[0] = rc
            return

        if target == "mako_kv_delete":
            obligations.append((
                f"cc_kvd_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.UGE(st.regs[2], bv64(1)),
                    z3.ULE(st.regs[2], bv64(64)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"cckvd_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cckvd_{st.steps}")
            rc = z3.BitVec(f"cckvd_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_db_code_put_chunk":
            obligations.append((
                f"cc_pc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    z3.ULT(st.regs[2], _MAX_CHUNKS),
                    z3.ULE(st.regs[4], _MAX_CHUNK),
                    _any_r(st.regs[3], st.regs[4]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccpc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccpc_{st.steps}")
            rc = z3.BitVec(f"ccpc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_db_code_get_chunk":
            cap = st.regs[4]
            obligations.append((
                f"cc_gc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    z3.ULT(st.regs[2], _MAX_CHUNKS),
                    _any_w(st.regs[3], cap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccgc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccgc_{st.steps}")
            rc = z3.BitVec(f"ccgc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, cap)))
            st.regs[0] = rc
            return

        if target == "mako_db_code_read_chunks":
            obligations.append((
                f"cc_rc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    _any_w(st.regs[2], st.regs[3]),
                    z3.ULE(st.regs[3], _MAX_CODE),
                    z3.ULE(st.regs[4], _MAX_CHUNKS),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccrc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccrc_{st.steps}")
            rc = z3.BitVec(f"ccrc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_db_code_save_chunked":
            obligations.append((
                f"cc_sc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    _any_r(st.regs[2], st.regs[3]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccsc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccsc_{st.steps}")
            rc = z3.BitVec(f"ccsc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_db_code_load_chunked":
            cap = st.regs[3]
            obligations.append((
                f"cc_lc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _KV_SIZE),
                    _any_r(st.regs[1], bv64(32)),
                    _any_w(st.regs[2], cap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"cclc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cclc_{st.steps}")
            rc = z3.BitVec(f"cclc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                rc < bv64(0), z3.And(z3.ULE(rc, cap), z3.ULE(rc, _MAX_CODE)),
            ))
            st.regs[0] = rc
            return

        if target == "mako_keccak256":
            obligations.append((
                f"cc_k_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)),
                    _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"cck_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cck_{st.steps}")
            return

        if target == "mako_trie_eq32":
            obligations.append((
                f"cc_eq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            clobber_caller_saved(st, f"cceq_{st.steps}")
            res = z3.BitVec(f"cceq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return

        if target == "mako_db_put_code":
            obligations.append((
                f"cc_dpc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _DB_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.ULE(st.regs[2], _MAX_CODE),
                    _any_w(st.regs[3], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"ccdpc_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ccdpc_{st.steps}")
            rc = z3.BitVec(f"ccdpc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        raise RuntimeError(f"Unexpected call target {target}")

    return handler


# 1. mako_db_code_chunk_count (exact EIP-170 ceiling-division specification)
register_spec(ProofSpec(
    name="mako_db_code_chunk_count",
    precond=lambda st: z3.ULE(st.regs[0], _MAX_CODE),
    postcond=lambda e, r: z3.And(
        r.regs[0] == _chunk_cnt_expr(e.regs[0]),
        z3.ULE(r.regs[0], _MAX_CHUNKS),
        z3.Implies(
            e.regs[0] != bv64(0),
            z3.And(
                z3.ULT((r.regs[0] - bv64(1)) << 12, e.regs[0]),
                z3.ULE(e.regs[0], r.regs[0] << 12),
            ),
        ),
    ),
))

# 2. mako_db_code_put_chunk
register_spec(ProofSpec(
    name="mako_db_code_put_chunk",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
        MemRegion("chunk", st.regs[3], st.regs[4], writable=False),
    ]),
    precond=lambda st: z3.ULE(st.regs[4], _MAX_CODE),
    call_handler=_make_cc_call_handler(12, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 3. mako_db_code_get_chunk
register_spec(ProofSpec(
    name="mako_db_code_get_chunk",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
        MemRegion("out", st.regs[3], st.regs[4], writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[4], _MAX_CODE),
    call_handler=_make_cc_call_handler(12, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[4])),
))

# 4. mako_db_code_save_chunked
register_spec(ProofSpec(
    name="mako_db_code_save_chunked",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
        MemRegion("code", st.regs[2], st.regs[3], writable=False),
    ]),
    precond=lambda st: z3.ULE(st.regs[3], _MAX_CBUF),
    call_handler=_make_cc_call_handler(16, save_cs_qwords=8),
    loops=(
        LoopInvariant(
            label=".Ldcsc_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 128, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[22], _MAX_CODE),
                st.regs[23] == _chunk_cnt_expr(st.regs[22]),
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

# 5. mako_db_code_read_chunks
register_spec(ProofSpec(
    name="mako_db_code_read_chunks",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
        MemRegion("out", st.regs[2], st.regs[3], writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[3], _MAX_CBUF),
    call_handler=_make_cc_call_handler(10),
    loops=(
        LoopInvariant(
            label=".Ldcrc_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[22], _MAX_CODE),
                z3.ULE(st.regs[23], _MAX_CHUNKS),
                z3.ULE(st.regs[24], st.regs[23]),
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
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 6. mako_db_code_load_chunked
register_spec(ProofSpec(
    name="mako_db_code_load_chunked",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
        MemRegion("out", st.regs[2], st.regs[3], writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[3], _MAX_CBUF),
    call_handler=_make_cc_call_handler(20, save_cs_qwords=8),
    postcond=lambda e, r: z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.ULE(r.regs[0], e.regs[3]), z3.ULE(r.regs[0], _MAX_CODE)),
    ),
))

# 7. mako_db_code_delete_chunked
register_spec(ProofSpec(
    name="mako_db_code_delete_chunked",
    setup=lambda st: st.regions.extend([
        MemRegion("kv", st.regs[0], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[1], bv64(32), writable=False),
    ]),
    call_handler=_make_cc_call_handler(16, save_cs_qwords=6),
    loops=(
        LoopInvariant(
            label=".Ldcdc_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 128, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], _MAX_CHUNKS),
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


# 8. mako_db_code_save_all_chunked
def _setup_dcsa(st: SymState) -> None:
    cp = load_le(st.mem.base, st.regs[0] + bv64(72), 8)
    cl = load_le(st.mem.base, st.regs[0] + bv64(88), 8)
    cb = load_le(st.mem.base, st.regs[0] + bv64(96), 8)
    cc = load_le(st.mem.base, st.regs[0] + bv64(104), 8)
    st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=False),
        MemRegion("kv", st.regs[1], _KV_SIZE, writable=True),
        MemRegion("codes", cp, cl << 6, writable=False),
        MemRegion("cbuf", cb, cc, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_db_code_save_all_chunked",
    setup=_setup_dcsa,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(88), 8), _MAX_TBL),
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(104), 8), _MAX_CBUF),
    ),
    call_handler=_make_cc_call_handler(10),
    loops=(
        LoopInvariant(
            label=".Ldcsa_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[1],
                st.regs[20] == load_le(e.mem.base, e.regs[0] + bv64(72), 8),
                st.regs[21] == load_le(e.mem.base, e.regs[0] + bv64(88), 8),
                st.regs[22] == load_le(e.mem.base, e.regs[0] + bv64(96), 8),
                st.regs[23] == load_le(e.mem.base, e.regs[0] + bv64(104), 8),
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

# 9. mako_db_code_load_to_db
register_spec(ProofSpec(
    name="mako_db_code_load_to_db",
    setup=lambda st: st.regions.extend([
        MemRegion("db", st.regs[0], _DB_SIZE, writable=True),
        MemRegion("kv", st.regs[1], _KV_SIZE, writable=True),
        MemRegion("chash", st.regs[2], bv64(32), writable=False),
        MemRegion("scratch", st.regs[3], st.regs[4], writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[4], _MAX_CBUF),
    call_handler=_make_cc_call_handler(10, save_cs_qwords=6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.ULE(r.regs[0], e.regs[4]), z3.ULE(r.regs[0], _MAX_CODE)),
    ),
))
