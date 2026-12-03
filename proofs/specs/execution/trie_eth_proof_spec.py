"""100% formal machine-code proofs for src/execution/trie/eth_proof.S (EIP-1186 eth_getProof)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_AP_SIZE = bv64(192)
_SP_SIZE = bv64(128)
_MPT_SIZE = bv64(5552)
_MAX_SLOTS = bv64(4096)
_MAX_PNODES = bv64(128)
_MAX_ARENA = bv64(1 << 20)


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


def _make_ep_call_handler(n_qwords: int):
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

        if target == "mako_trie_empty_root":
            obligations.append((
                f"ep_er_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], bv64(32))),
            ))
            st.mem = _restore_stack(z3.Array(f"eper_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"eper_{st.steps}")
            return
        if target == "mako_keccak256":
            obligations.append((
                f"ep_kec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epkec_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epkec_{st.steps}")
            return
        if target == "mako_u256_to_be":
            obligations.append((
                f"ep_u2b_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(32)), _any_r(st.regs[1], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epu2b_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epu2b_{st.steps}")
            return
        if target == "mako_u256_is_zero":
            obligations.append((
                f"ep_u0_0x{st.pc:x}",
                z3.Implies(pcond, _any_r(st.regs[0], bv64(32))),
            ))
            clobber_caller_saved(st, f"epu0_{st.steps}")
            res = z3.BitVec(f"epu0_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_rlp_decode_list":
            obligations.append((
                f"ep_dl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], bv64(16)), _any_w(st.regs[1], bv64(16)),
                )),
            ))
            # Preserve callee-saved slots (0..31); allow stack Slice outs (32..63) to update.
            saved_cs = _preserve_stack(st, 4)
            st.mem = _restore_stack(z3.Array(f"epdl_{st.steps}", BV64, BV8), st.sp, saved_cs)
            clobber_caller_saved(st, f"epdl_{st.steps}")
            res = z3.BitVec(f"epdl_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target in ("mako_rlp_decode_u64", "mako_rlp_decode_u256", "mako_rlp_decode_b256"):
            out_sz = bv64(8) if target == "mako_rlp_decode_u64" else bv64(32)
            obligations.append((
                f"ep_dec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], out_sz), _any_w(st.regs[1], bv64(16)),
                )),
            ))
            saved_cs = _preserve_stack(st, 4)
            st.mem = _restore_stack(z3.Array(f"epdec_{st.steps}", BV64, BV8), st.sp, saved_cs)
            clobber_caller_saved(st, f"epdec_{st.steps}")
            res = z3.BitVec(f"epdec_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_trie_verify_proof":
            obligations.append((
                f"ep_vp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_r(st.regs[3], st.regs[4] << 4),
                    _any_w(st.regs[5], st.regs[6]),
                )),
            ))
            cap = st.regs[6]
            saved_cs = _preserve_stack(st, 6)
            st.mem = _restore_stack(z3.Array(f"epvp_{st.steps}", BV64, BV8), st.sp, saved_cs)
            clobber_caller_saved(st, f"epvp_{st.steps}")
            res = z3.BitVec(f"epvp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, cap)))
            st.regs[0] = res
            return
        if target == "mako_trie_generate_proof":
            obligations.append((
                f"ep_gp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE),
                    _any_r(st.regs[1], st.regs[2]),
                    _any_w(st.regs[3], st.regs[4] << 4),
                    _any_w(st.regs[5], st.regs[6]),
                )),
            ))
            max_n = st.regs[4]
            st.mem = _restore_stack(z3.Array(f"epgp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epgp_{st.steps}")
            res = z3.BitVec(f"epgp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, max_n)))
            st.regs[0] = res
            return
        if target == "mako_trie_set_empty_account":
            obligations.append((
                f"ep_sea_0x{st.pc:x}",
                z3.Implies(pcond, _any_w(st.regs[0], _AP_SIZE)),
            ))
            st.mem = _restore_stack(z3.Array(f"epsea_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epsea_{st.steps}")
            return
        if target == "mako_trie_decode_account_rlp":
            obligations.append((
                f"ep_dar_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[1]), _any_w(st.regs[2], _AP_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epdar_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epdar_{st.steps}")
            res = z3.BitVec(f"epdar_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_trie_decode_storage_val":
            obligations.append((
                f"ep_dsv_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[1]), _any_w(st.regs[2], bv64(32)),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epdsv_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epdsv_{st.steps}")
            res = z3.BitVec(f"epdsv_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_trie_verify_account_proof":
            obligations.append((
                f"ep_vap_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)), _any_w(st.regs[1], _AP_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epvap_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epvap_{st.steps}")
            res = z3.BitVec(f"epvap_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_trie_verify_storage_proof":
            obligations.append((
                f"ep_vsp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], bv64(32)), _any_w(st.regs[1], _SP_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epvsp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epvsp_{st.steps}")
            res = z3.BitVec(f"epvsp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res < bv64(0)))
            st.regs[0] = res
            return
        if target == "mako_trie_gen_account_proof":
            obligations.append((
                f"ep_gap_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE), _any_w(st.regs[1], _AP_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epgap_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epgap_{st.steps}")
            res = z3.BitVec(f"epgap_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, _MAX_PNODES)))
            st.regs[0] = res
            return
        if target == "mako_trie_gen_storage_proof":
            obligations.append((
                f"ep_gsp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], _MPT_SIZE), _any_w(st.regs[1], _SP_SIZE),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"epgsp_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"epgsp_{st.steps}")
            res = z3.BitVec(f"epgsp_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, _MAX_PNODES)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target {target!r}")

    return handler


# 1. mako_trie_set_empty_account
register_spec(ProofSpec(
    name="mako_trie_set_empty_account",
    setup=lambda st: st.regions.append(MemRegion("ap", st.regs[0], _AP_SIZE, writable=True)),
    call_handler=_make_ep_call_handler(4),
))

# 2. mako_trie_decode_account_rlp
register_spec(ProofSpec(
    name="mako_trie_decode_account_rlp",
    setup=lambda st: st.regions.extend([
        MemRegion("rlp", st.regs[0], st.regs[1], writable=False),
        MemRegion("ap", st.regs[2], _AP_SIZE, writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[1], bv64(4096)),
    call_handler=_make_ep_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))

# 3. mako_trie_decode_storage_val
register_spec(ProofSpec(
    name="mako_trie_decode_storage_val",
    setup=lambda st: st.regions.extend([
        MemRegion("rlp", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(32), writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[1], bv64(4096)),
    call_handler=_make_ep_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 4. mako_trie_verify_account_proof
def _setup_vap(st: SymState) -> None:
    ap = st.regs[1]
    pn = load_le(st.mem.base, ap + bv64(144), 8)
    pc = load_le(st.mem.base, ap + bv64(40), 8)
    st.regions.extend([
        MemRegion("root", st.regs[0], bv64(32), writable=False),
        MemRegion("ap", ap, _AP_SIZE, writable=True),
        MemRegion("pnodes", pn, pc << 4, writable=False),
    ])


def _pre_vap(st: SymState) -> z3.BoolRef:
    ap = st.regs[1]
    pc = load_le(st.mem.base, ap + bv64(40), 8)
    return z3.ULE(pc, _MAX_PNODES)


register_spec(ProofSpec(
    name="mako_trie_verify_account_proof",
    setup=_setup_vap,
    precond=_pre_vap,
    call_handler=_make_ep_call_handler(28),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 5. mako_trie_verify_storage_proof
def _setup_vsp(st: SymState) -> None:
    sp_p = st.regs[1]
    pn = load_le(st.mem.base, sp_p + bv64(80), 8)
    pc = load_le(st.mem.base, sp_p + bv64(72), 8)
    st.regions.extend([
        MemRegion("shash", st.regs[0], bv64(32), writable=False),
        MemRegion("sp", sp_p, _SP_SIZE, writable=True),
        MemRegion("pnodes", pn, pc << 4, writable=False),
    ])


def _pre_vsp(st: SymState) -> z3.BoolRef:
    sp_p = st.regs[1]
    pc = load_le(st.mem.base, sp_p + bv64(72), 8)
    return z3.ULE(pc, _MAX_PNODES)


register_spec(ProofSpec(
    name="mako_trie_verify_storage_proof",
    setup=_setup_vsp,
    precond=_pre_vsp,
    call_handler=_make_ep_call_handler(24),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 6. mako_trie_verify_eth_proof
register_spec(ProofSpec(
    name="mako_trie_verify_eth_proof",
    setup=lambda st: st.regions.extend([
        MemRegion("root", st.regs[0], bv64(32), writable=False),
        MemRegion("ap", st.regs[1], _AP_SIZE, writable=True),
        MemRegion("slots", st.regs[2], st.regs[3] << 7, writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[3], _MAX_SLOTS),
    call_handler=_make_ep_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lvep_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[1],
                st.regs[20] == e.regs[2],
                st.regs[21] == e.regs[3],
                st.regs[22] == e.regs[1] + bv64(80),
                z3.ULE(st.regs[23], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 29, 30,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
))


# 7. mako_trie_gen_account_proof
def _setup_gap(st: SymState) -> None:
    ap = st.regs[1]
    pn = load_le(st.mem.base, ap + bv64(144), 8)
    mn = load_le(st.mem.base, ap + bv64(152), 8)
    ar = load_le(st.mem.base, ap + bv64(160), 8)
    ac = load_le(st.mem.base, ap + bv64(168), 8)
    st.regions.extend([
        MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("ap", ap, _AP_SIZE, writable=True),
        MemRegion("pnodes", pn, mn << 4, writable=True),
        MemRegion("arena", ar, ac, writable=True),
    ])


def _pre_gap(st: SymState) -> z3.BoolRef:
    ap = st.regs[1]
    mn = load_le(st.mem.base, ap + bv64(152), 8)
    ac = load_le(st.mem.base, ap + bv64(168), 8)
    return z3.And(z3.ULE(mn, _MAX_PNODES), z3.ULE(ac, _MAX_ARENA))


register_spec(ProofSpec(
    name="mako_trie_gen_account_proof",
    setup=_setup_gap,
    precond=_pre_gap,
    call_handler=_make_ep_call_handler(14),
    postcond=lambda e, r: z3.Or(
        r.regs[0] < bv64(0),
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[1] + bv64(152), 8)),
    ),
))


# 8. mako_trie_gen_storage_proof
def _setup_gsp(st: SymState) -> None:
    sp_p = st.regs[1]
    pn = load_le(st.mem.base, sp_p + bv64(80), 8)
    mn = load_le(st.mem.base, sp_p + bv64(88), 8)
    ar = load_le(st.mem.base, sp_p + bv64(96), 8)
    ac = load_le(st.mem.base, sp_p + bv64(104), 8)
    st.regions.extend([
        MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("sp", sp_p, _SP_SIZE, writable=True),
        MemRegion("pnodes", pn, mn << 4, writable=True),
        MemRegion("arena", ar, ac, writable=True),
    ])


def _pre_gsp(st: SymState) -> z3.BoolRef:
    sp_p = st.regs[1]
    mn = load_le(st.mem.base, sp_p + bv64(88), 8)
    ac = load_le(st.mem.base, sp_p + bv64(104), 8)
    return z3.And(z3.ULE(mn, _MAX_PNODES), z3.ULE(ac, _MAX_ARENA))


register_spec(ProofSpec(
    name="mako_trie_gen_storage_proof",
    setup=_setup_gsp,
    precond=_pre_gsp,
    call_handler=_make_ep_call_handler(18),
    postcond=lambda e, r: z3.Or(
        r.regs[0] < bv64(0),
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[1] + bv64(88), 8)),
    ),
))


# 9. mako_trie_gen_eth_proof
register_spec(ProofSpec(
    name="mako_trie_gen_eth_proof",
    setup=lambda st: st.regions.extend([
        MemRegion("ampt", st.regs[0], _MPT_SIZE, writable=True),
        MemRegion("smpt", st.regs[1], _MPT_SIZE, writable=True),
        MemRegion("ap", st.regs[2], _AP_SIZE, writable=True),
        MemRegion("slots", st.regs[3], st.regs[4] << 7, writable=True),
    ]),
    precond=lambda st: z3.ULE(st.regs[4], _MAX_SLOTS),
    call_handler=_make_ep_call_handler(8),
    loops=(
        LoopInvariant(
            label=".Lgep_loop",
            invariant=lambda e, st: z3.And(
                *_saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[1],
                st.regs[20] == e.regs[3],
                st.regs[21] == e.regs[4],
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
