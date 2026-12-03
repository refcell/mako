"""100% formal machine-code proofs for src/execution/trie/block_roots.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_SLICE_SIZE = 16
_TRIE_BLD_SIZE = bv64(55360)
_MPT_SIZE = bv64(5552)
_MAX_ITEMS = bv64(1 << 20)
_TRIE_MAX_DEPTH = bv64(65)
_MAX_ARENA = bv64(1 << 20)
_MAX_OUT = bv64(1 << 16)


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


def _make_br_call_handler(n_qwords: int, save_cs_qwords: int = 0):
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

        if target == "mako_rlp_encode_u64":
            obligations.append((
                f"br_u64_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(16)),
                    z3.UGE(st.regs[1], bv64(16)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"bru64_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"bru64_{st.steps}")
            klen = z3.BitVec(f"bru64_r_{st.steps}", 64)
            st.path_conds.append(z3.And(z3.UGE(klen, bv64(1)), z3.ULE(klen, bv64(9))))
            st.regs[0] = klen
            return

        if target == "mako_trie_key_to_nibbles":
            klen = st.regs[2]
            obligations.append((
                f"br_k2n_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], klen * bv64(2)),
                    _any_r(st.regs[1], klen),
                    z3.UGE(klen, bv64(1)),
                    z3.ULE(klen, bv64(9)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brk2n_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brk2n_{st.steps}")
            st.regs[0] = klen * bv64(2)
            return

        if target == "mako_trie_builder_init":
            obligations.append((
                f"br_bi_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _TRIE_BLD_SIZE)),
            ))
            st.mem = _restore_stack(z3.Array(f"brbi_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brbi_{st.steps}")
            return

        if target == "mako_trie_rlp_index_order":
            cnt = st.regs[1]
            obligations.append((
                f"br_ord_0x{st.pc:x}",
                z3.Implies(pcond, z3.ULT(st.regs[0], cnt)),
            ))
            clobber_caller_saved(st, f"brord_{st.steps}")
            idx = z3.BitVec(f"brord_r_{st.steps}", 64)
            st.path_conds.append(z3.ULT(idx, cnt))
            st.regs[0] = idx
            return

        if target == "mako_trie_rlp_index_nibs":
            obligations.append((
                f"br_rn_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[1], bv64(32))),
            ))
            st.mem = _restore_stack(z3.Array(f"brrn_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brrn_{st.steps}")
            nlen = z3.BitVec(f"brrn_r_{st.steps}", 64)
            st.path_conds.append(z3.And(z3.UGE(nlen, bv64(2)), z3.ULE(nlen, bv64(18))))
            st.regs[0] = nlen
            return

        if target == "mako_trie_builder_add":
            obligations.append((
                f"br_ba_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _TRIE_BLD_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.ULE(st.regs[2], bv64(18)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brba_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brba_{st.steps}")
            rc = z3.BitVec(f"brba_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_trie_builder_finish":
            obligations.append((
                f"br_bf_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _TRIE_BLD_SIZE),
                    _any_w(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brbf_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brbf_{st.steps}")
            rc = z3.BitVec(f"brbf_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_mpt_insert":
            obligations.append((
                f"br_mi_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.ULE(st.regs[2], bv64(9)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brmi_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brmi_{st.steps}")
            rc = z3.BitVec(f"brmi_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc == bv64(0), rc < bv64(0)))
            st.regs[0] = rc
            return

        if target == "mako_trie_generate_proof":
            max_n = st.regs[4]
            acap = st.regs[6]
            obligations.append((
                f"br_gp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.ULE(st.regs[2], bv64(9)),
                    _any_w(st.regs[3], max_n << 4),
                    _any_w(st.regs[5], acap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brgp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brgp_{st.steps}")
            rc = z3.BitVec(f"brgp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, max_n)))
            st.regs[0] = rc
            return

        if target == "mako_trie_verify_proof":
            cnt = st.regs[4]
            ocap = st.regs[6]
            obligations.append((
                f"br_vp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)),
                    _any_r(st.regs[1], st.regs[2]),
                    z3.ULE(st.regs[2], bv64(9)),
                    _any_r(st.regs[3], cnt << 4),
                    _any_w(st.regs[5], ocap),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"brvp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"brvp_{st.steps}")
            rc = z3.BitVec(f"brvp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(rc < bv64(0), z3.ULE(rc, ocap)))
            st.regs[0] = rc
            return

        raise RuntimeError(f"Unexpected call target {target}")

    return handler


# 1. mako_trie_rlp_index_order(pos, count) -> item index in [0, count)
def _post_rlp_index_order(e: SymState, r: SymState) -> z3.BoolRef:
    pos, cnt = e.regs[0], e.regs[1]
    pivot = z3.If(z3.ULT(cnt - bv64(1), bv64(127)), cnt - bv64(1), bv64(127))
    expected = z3.If(
        z3.Or(cnt == bv64(0), z3.UGE(pos, cnt)),
        bv64(0),
        z3.If(
            z3.ULT(pos, pivot),
            pos + bv64(1),
            z3.If(pos == pivot, bv64(0), pos),
        ),
    )
    in_range = z3.Implies(z3.UGT(cnt, bv64(0)), z3.ULT(r.regs[0], cnt))
    zero_iff = z3.Implies(
        z3.And(z3.UGT(cnt, bv64(0)), z3.ULT(pos, cnt)),
        (r.regs[0] == bv64(0)) == (pos == pivot),
    )
    return z3.And(r.regs[0] == expected, in_range, zero_iff)


register_spec(ProofSpec(
    name="mako_trie_rlp_index_order",
    postcond=_post_rlp_index_order,
))

# 2. mako_trie_rlp_index_nibs(idx, out_nibs[18]) -> 2..18
register_spec(ProofSpec(
    name="mako_trie_rlp_index_nibs",
    setup=lambda st: st.regions.append(
        MemRegion("out_nibs", st.regs[1], bv64(32), writable=True)
    ),
    call_handler=_make_br_call_handler(6, save_cs_qwords=4),
    postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(2)), z3.ULE(r.regs[0], bv64(18))),
))

# 3. mako_trie_ordered_root(out_root, items, count, scratch) -> OK or err
register_spec(ProofSpec(
    name="mako_trie_ordered_root",
    setup=lambda st: st.regions.extend([
        MemRegion("out_root", st.regs[0], bv64(32), writable=True),
        MemRegion("items", st.regs[1], st.regs[2] << 4, writable=False),
        MemRegion("scratch", st.regs[3], _TRIE_BLD_SIZE, writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[2], _MAX_ITEMS),
    call_handler=_make_br_call_handler(12, save_cs_qwords=8),
    loops=(
        LoopInvariant(
            label=".Lor_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[23],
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

# 4. mako_trie_ordered_build_mpt(m, items, count) -> OK or err
register_spec(ProofSpec(
    name="mako_trie_ordered_build_mpt",
    setup=lambda st: st.regions.extend([
        MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("items", st.regs[1], st.regs[2] << 4, writable=False),
    ]),
    precond=lambda st: z3.ULE(st.regs[2], _MAX_ITEMS),
    call_handler=_make_br_call_handler(10, save_cs_qwords=6),
    loops=(
        LoopInvariant(
            label=".Lobm_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 80, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[22],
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

# 5. mako_trie_gen_ordered_proof(m, idx, out_nodes, max_nodes, arena, arena_cap)
register_spec(ProofSpec(
    name="mako_trie_gen_ordered_proof",
    setup=lambda st: st.regions.extend([
        MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("out_nodes", st.regs[2], st.regs[3] << 4, writable=True),
        MemRegion("arena", st.regs[4], st.regs[5], writable=True),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[3], _TRIE_MAX_DEPTH),
        z3.ULE(st.regs[5], _MAX_ARENA),
    ),
    call_handler=_make_br_call_handler(12, save_cs_qwords=8),
    postcond=lambda e, r: z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3])),
))

# 6. mako_trie_verify_ordered_proof(root, idx, proof, count, out_val, out_cap)
register_spec(ProofSpec(
    name="mako_trie_verify_ordered_proof",
    setup=lambda st: st.regions.extend([
        MemRegion("root", st.regs[0], bv64(32), writable=False),
        MemRegion("proof", st.regs[2], st.regs[3] << 4, writable=False),
        MemRegion("out_val", st.regs[4], st.regs[5], writable=True),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[3], _TRIE_MAX_DEPTH),
        z3.ULE(st.regs[5], _MAX_OUT),
    ),
    call_handler=_make_br_call_handler(12, save_cs_qwords=8),
    postcond=lambda e, r: z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[5])),
))
