"""100% formal machine-code proofs for src/testing/sim/challenge_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_INV = bv64(-1)
_OVF = bv64(-2)
_FULL = bv64(-14)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...], big: bool = False
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _ch_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_zero":
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"ch_bz_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(st.regs[1] == bv64(32), st.regs[1] == bv64(128))),
        ))
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ch_bzm_0x{st.pc:x}")
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ch_ps_0x{st.pc:x}")
        clobber_caller_saved(st, f"ps_{st.steps}")
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ch_pn_0x{st.pc:x}")
        clobber_caller_saved(st, f"pn_{st.steps}")
        return
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ch_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ch_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"ch_bi_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"ch_be_0x{st.pc:x}")
        clobber_caller_saved(st, f"bi_{st.steps}")
        return
    if target == "mako_fdg_bond_deposit":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"ch_bd_0x{st.pc:x}")
        clobber_caller_saved(st, f"bd_{st.steps}")
        res = z3.BitVec(f"bd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(3)), res == _INV, res == _OVF, res == _FULL))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_slash":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"ch_bs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bs_{st.steps}")
        res = z3.BitVec(f"bs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"ch_bt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ch_btr_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"ch_bta_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt_{st.steps}")
        res = z3.BitVec(f"bt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_audit":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"ch_ba_0x{st.pc:x}")
        clobber_caller_saved(st, f"ba_{st.steps}")
        res = z3.BitVec(f"ba_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV))
        st.regs[0] = res
        return
    if target == "mako_dweth_can_withdraw":
        clobber_caller_saved(st, f"dw_{st.steps}")
        res = z3.BitVec(f"dw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_scan_select_next_anchor":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"ch_sa_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"ch_sao_0x{st.pc:x}")
        out_p = st.regs[4]
        idx_s = z3.BitVec(f"sao_{st.steps}", 64)
        st.mem = st.mem.store(out_p, idx_s, 8)
        clobber_caller_saved(st, f"sa_{st.steps}")
        return
    if target == "mako_sim_ch_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ch_ci_0x{st.pc:x}")
        clobber_caller_saved(st, f"ci_{st.steps}")
        return
    if target == "mako_sim_ch_fund_epoch":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"ch_fe0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"ch_fe1_0x{st.pc:x}")
        clobber_caller_saved(st, f"fe_{st.steps}")
        res = z3.BitVec(f"fe_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV, res == _OVF, res == _FULL))
        st.regs[0] = res
        return
    if target == "mako_sim_ch_build_epoch":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ch_be0_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 512, True, obligations, f"ch_be4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 128, True, obligations, f"ch_be5_0x{st.pc:x}")
        clobber_caller_saved(st, f"be_{st.steps}")
        return
    if target == "mako_scan_window":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"ch_sw0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"ch_sw1_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 128, True, obligations, f"ch_sw4_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"ch_sw6_0x{st.pc:x}")
        out_p = st.regs[6]
        cnt_s = z3.BitVec(f"swc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(cnt_s, bv64(4)))
        st.mem = st.mem.store(out_p, cnt_s, 8)
        clobber_caller_saved(st, f"sw_{st.steps}")
        res = z3.BitVec(f"sw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _OVF))
        st.regs[0] = res
        return
    if target in ("mako_sim_ch_apply_actions", "mako_sim_ch_finalize_epoch"):
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ch_ep_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, True, obligations, f"ch_gm_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 40, True, obligations, f"ch_ld_0x{st.pc:x}")
        clobber_caller_saved(st, f"af_{st.steps}")
        res = z3.BitVec(f"af_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV))
        st.regs[0] = res
        return
    if target == "mako_sim_challenge_scenario":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ch_sc_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_{st.steps}")
        res = z3.BitVec(f"sc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _INV, res == _OVF, res == _FULL))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_sim_ch_init",
    setup=lambda st: st.regions.append(MemRegion("ep", st.regs[0], bv64(64), True)),
    postcond=lambda e, st: z3.And(
        load_le(st.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(st.mem, e.regs[0] + bv64(24), 8) == e.regs[4],
        load_le(st.mem, e.regs[0] + bv64(56), 8) == bv64(0),
    ),
))


def _setup_be(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[4] = bv64(0x2000_0000)
    st.regs[5] = bv64(0x3000_0000)
    st.regions.append(MemRegion("prng", st.regs[0], bv64(32), True))
    st.regions.append(MemRegion("games", st.regs[4], bv64(8 * 128), True))
    st.regions.append(MemRegion("roots", st.regs[5], bv64(8 * 32), True))


register_spec(ProofSpec(
    name="mako_sim_ch_build_epoch",
    setup=_setup_be,
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lscb_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
                z3.ULE(e.regs[6], bv64(8)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                st.regs[25] == e.regs[6],
                z3.ULE(st.regs[26], e.regs[6]),
            ),
            variant=lambda e, st: e.regs[6] - st.regs[26],
            havoc_regs=(0, 1, 8, 9, 10, 11, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_aa(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[3] = bv64(0x3000_0000)
    st.regs[5] = bv64(0x4000_0000)
    st.regions.append(MemRegion("ep", st.regs[0], bv64(64), True))
    st.regions.append(MemRegion("games", st.regs[1], bv64(8 * 128), True))
    st.regions.append(MemRegion("actions", st.regs[3], bv64(8 * 32), False))
    st.regions.append(MemRegion("ledger", st.regs[5], bv64(40), True))


register_spec(ProofSpec(
    name="mako_sim_ch_apply_actions",
    setup=_setup_aa,
    precond=lambda e: z3.And(z3.ULE(e.regs[2], bv64(8)), z3.ULE(e.regs[4], bv64(8))),
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lsca_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                z3.ULE(st.regs[25], e.regs[4]),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[25],
            havoc_regs=(0, 1, 2, 8, 9, 10, 11, 12, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _INV),
))


def _setup_fe(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[2] = bv64(0x3000_0000)
    st.regs[5] = bv64(0x4000_0000)
    st.regions.append(MemRegion("ep", st.regs[0], bv64(64), True))
    st.regions.append(MemRegion("games", st.regs[1], bv64(8 * 128), True))
    st.regions.append(MemRegion("roots", st.regs[2], bv64(8 * 32), False))
    st.regions.append(MemRegion("ledger", st.regs[5], bv64(40), True))


register_spec(ProofSpec(
    name="mako_sim_ch_finalize_epoch",
    setup=_setup_fe,
    precond=lambda e: z3.And(z3.UGE(e.regs[3], bv64(1)), z3.ULE(e.regs[3], bv64(8))),
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lscf_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                z3.ULE(st.regs[25], e.regs[3]),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 8, 9, 10, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _INV),
))


def _setup_fund(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regions.append(MemRegion("ledger", st.regs[0], bv64(40), True))
    st.regions.append(MemRegion("entries", st.regs[1], bv64(4 * 32), True))


register_spec(ProofSpec(
    name="mako_sim_ch_fund_epoch",
    setup=_setup_fund,
    precond=lambda e: z3.ULE(e.regs[2], bv64(4)),
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lscfe_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[2],
                z3.ULE(st.regs[21], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[21],
            havoc_regs=(0, 1, 2, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == _OK, st.regs[0] == _INV, st.regs[0] == _OVF, st.regs[0] == _FULL
    ),
))


register_spec(ProofSpec(
    name="mako_sim_challenge_scenario",
    stack_limit=1280,
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), True)),
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lscs_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 1152, (19, 20, 21, 22, 23, 24)),
                z3.ULE(e.regs[1], bv64(64)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[22], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == _OK, st.regs[0] == _INV, st.regs[0] == _OVF, st.regs[0] == _FULL),
        z3.Implies(z3.UGT(e.regs[1], bv64(64)), st.regs[0] == _INV),
    ),
))


register_spec(ProofSpec(
    name="mako_sim_challenge_swarm",
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[2], bv64(8), True)),
    call_handler=_ch_call,
    loops=(
        LoopInvariant(
            label=".Lscsw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[20], bv64(100000)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 19, 20, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == _OK, st.regs[0] == _INV, st.regs[0] == _OVF, st.regs[0] == _FULL
    ),
))
