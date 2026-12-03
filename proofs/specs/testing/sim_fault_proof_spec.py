"""100% formal machine-code proofs for src/testing/sim/fault_proof_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_FULL = bv64(-14)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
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


def _fp_dst_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_fdg_resolve":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"fp_rs_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(1), res == bv64(2), res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_slash":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"fp_bs_0x{st.pc:x}")
        clobber_caller_saved(st, f"bs_{st.steps}")
        res = z3.BitVec(f"bs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fp_bt_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"fp_br_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"fp_ba_0x{st.pc:x}")
        clobber_caller_saved(st, f"bt_{st.steps}")
        res = z3.BitVec(f"bt_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_audit":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"fp_au_0x{st.pc:x}")
        clobber_caller_saved(st, f"au_{st.steps}")
        res = z3.BitVec(f"au_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_run_seed":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"fp_sd_0x{st.pc:x}")
        clobber_caller_saved(st, f"sd_{st.steps}")
        res = z3.BitVec(f"sd_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_proof_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fp_or_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fp_or_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"fp_or_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"fp_or_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"or_{st.steps}")
        return
    if target == "mako_fdg_game_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"fp_gi_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"fp_gi_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 32, False, obligations, f"fp_gi_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"gi_{st.steps}")
        res = z3.BitVec(f"gi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fp_bi_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, True, obligations, f"fp_bi_e_0x{st.pc:x}")
        clobber_caller_saved(st, f"bi_{st.steps}")
        return
    if target == "mako_fdg_bond_deposit":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fp_bd_0x{st.pc:x}")
        clobber_caller_saved(st, f"bd_{st.steps}")
        res = z3.BitVec(f"bd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.ULE(res, bv64(3)),
            res == _MAKO_ERR_INVALID,
            res == _MAKO_ERR_FULL,
            res == _MAKO_ERR_OVERFLOW,
        ))
        st.regs[0] = res
        return
    if target == "mako_fdg_add_claim":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"fp_ac_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"fp_ac_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"ac_{st.steps}")
        res = z3.BitVec(f"ac_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.ULE(res, bv64(3)), res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"fp_eq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fp_eq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        res = z3.BitVec(f"eq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_fdg_step_disprove":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"fp_sdg_0x{st.pc:x}")
        clobber_caller_saved(st, f"sdg_{st.steps}")
        res = z3.BitVec(f"sdg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_dispute_settle_game":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"fp_sg_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, True, obligations, f"fp_sg_l_0x{st.pc:x}")
        clobber_caller_saved(st, f"sg_{st.steps}")
        res = z3.BitVec(f"sg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_dispute_round":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"fp_dr_0x{st.pc:x}")
        clobber_caller_saved(st, f"dr_{st.steps}")
        res = z3.BitVec(f"dr_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_OVERFLOW)
        )
        st.regs[0] = res
        return
    if target == "mako_sim_dispute_play_claims":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"fp_pc_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 192, True, obligations, f"fp_pc_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 40, True, obligations, f"fp_pc_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"fp_pc_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, False, obligations, f"fp_pc_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"pc_{st.steps}")
        res = z3.BitVec(f"pc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_sim_dispute_settle_game",
    setup=lambda st: (
        st.regions.append(MemRegion("game", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("ledger", st.regs[1], bv64(40), writable=True)),
    ),
    call_handler=_fp_dst_call,
    loops=(
        LoopInvariant(
            label=".Lsdsg_settle",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 80, (19, 20, 21, 22)),
                st.regs[19] == e.regs[1],
                z3.ULE(st.regs[21], bv64(3)),
            ),
            variant=lambda e, st: bv64(3) - st.regs[21],
            havoc_regs=(0, 1, 2, 3, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))

register_spec(ProofSpec(
    name="mako_sim_dispute_round",
    stack_limit=640,
    setup=lambda st: st.regions.append(MemRegion("out_win", st.regs[2], bv64(8), writable=True)),
    call_handler=_fp_dst_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))

register_spec(ProofSpec(
    name="mako_sim_dispute_play_claims",
    setup=lambda st: (
        st.regions.append(MemRegion("game", st.regs[0], bv64(64), writable=True)),
        st.regions.append(MemRegion("claims", st.regs[1], bv64(192), writable=True)),
        st.regions.append(MemRegion("ledger", st.regs[2], bv64(40), writable=True)),
        st.regions.append(MemRegion("bentries", st.regs[3], bv64(96), writable=True)),
        st.regions.append(MemRegion("true_r", st.regs[4], bv64(32), writable=False)),
        st.regions.append(MemRegion("claim_r", st.regs[5], bv64(32), writable=False)),
    ),
    call_handler=_fp_dst_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))

register_spec(ProofSpec(
    name="mako_sim_dispute_swarm",
    call_handler=_fp_dst_call,
    loops=(
        LoopInvariant(
            label=".Lsds_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20)),
                z3.ULE(st.regs[20], bv64(10000)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_OVERFLOW,
    ),
))
