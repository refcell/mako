"""100% formal machine-code proofs for src/testing/sim/l2_e2e_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_CRYPTO = bv64(-15)

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)

_E2E_SIZE = 128
_E2E_SEED = 0
_E2E_L1_BLOCK = 8
_E2E_L1_TS = 16
_E2E_ANCHOR_L2 = 32
_E2E_EPOCHS = 40
_E2E_BAD_FINAL = 88
_E2E_DIGEST = 96

_L1REF_SIZE = 128
_PCUR_SIZE = 48
_SGAM_SIZE = 128
_SGAM_GAME_TYPE = 32
_SGAM_STATUS = 40
_BLED_SIZE = 40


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


def _e2e_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_l1_verify_chain_link":
        check_mem_access(st, st.regs[0], _L1REF_SIZE, False, obligations, f"vcl0_{st.pc:x}")
        check_mem_access(st, st.regs[1], _L1REF_SIZE, False, obligations, f"vcl1_{st.pc:x}")
        clobber_caller_saved(st, f"vcl_{st.steps}")
        res = z3.BitVec(f"vcl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_l1_beacon_slot":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"bs_o_{st.pc:x}")
        clobber_caller_saved(st, f"bs_{st.steps}")
        res = z3.BitVec(f"bs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], _L1REF_SIZE, True, obligations, f"bc0_{st.pc:x}")
        check_mem_access(st, st.regs[1], _L1REF_SIZE, False, obligations, f"bc1_{st.pc:x}")
        clobber_caller_saved(st, f"bc_{st.steps}")
        return
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], _L1REF_SIZE, True, obligations, f"bz0_{st.pc:x}")
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_proof_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ov0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ov1_{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ov2_{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"ov3_{st.pc:x}")
        clobber_caller_saved(st, f"ov_{st.steps}")
        return
    if target == "mako_pcur_init":
        check_mem_access(st, st.regs[0], _PCUR_SIZE, True, obligations, f"pci0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"pci1_{st.pc:x}")
        clobber_caller_saved(st, f"pci_{st.steps}")
        res = z3.BitVec(f"pci_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_pcur_advance":
        check_mem_access(st, st.regs[0], _PCUR_SIZE, True, obligations, f"pca0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"pca1_{st.pc:x}")
        clobber_caller_saved(st, f"pca_{st.steps}")
        res = z3.BitVec(f"pca_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_prop_next_target":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"pnt0_{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"pnt3_{st.pc:x}")
        clobber_caller_saved(st, f"pnt_{st.steps}")
        res = z3.BitVec(f"pnt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_cdrv_attempt_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cai0_{st.pc:x}")
        clobber_caller_saved(st, f"cai_{st.steps}")
        res = z3.BitVec(f"cai_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target in (
        "mako_cdrv_apply_prover", "mako_cdrv_apply_chain",
        "mako_cdrv_apply_reprove_started", "mako_cdrv_apply_submit",
    ):
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cd_{st.pc:x}")
        clobber_caller_saved(st, f"cd_{st.steps}")
        res = z3.BitVec(f"cd_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(6)))
        st.regs[0] = res
        return
    if target == "mako_cdrv_bond_classify":
        clobber_caller_saved(st, f"cbc_{st.steps}")
        res = z3.BitVec(f"cbc_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(3)))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], _BLED_SIZE, True, obligations, f"bi0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"bi1_{st.pc:x}")
        clobber_caller_saved(st, f"bi_{st.steps}")
        return
    if target == "mako_fdg_bond_deposit":
        check_mem_access(st, st.regs[0], _BLED_SIZE, True, obligations, f"bd0_{st.pc:x}")
        clobber_caller_saved(st, f"bd_{st.steps}")
        res = z3.BitVec(f"bd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(3)), res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_slash":
        check_mem_access(st, st.regs[0], _BLED_SIZE, True, obligations, f"bsl0_{st.pc:x}")
        clobber_caller_saved(st, f"bsl_{st.steps}")
        res = z3.BitVec(f"bsl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], _BLED_SIZE, True, obligations, f"bst0_{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"bst2_{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"bst3_{st.pc:x}")
        clobber_caller_saved(st, f"bst_{st.steps}")
        res = z3.BitVec(f"bst_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_fdg_bond_audit":
        check_mem_access(st, st.regs[0], _BLED_SIZE, False, obligations, f"bau0_{st.pc:x}")
        clobber_caller_saved(st, f"bau_{st.steps}")
        res = z3.BitVec(f"bau_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_scan_decide_action":
        check_mem_access(st, st.regs[0], _SGAM_SIZE, False, obligations, f"sda0_{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sda2_{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"sda3_{st.pc:x}")
        clobber_caller_saved(st, f"sda_{st.steps}")
        res = z3.BitVec(f"sda_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ps0_{st.pc:x}")
        clobber_caller_saved(st, f"ps_{st.steps}")
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pn0_{st.pc:x}")
        clobber_caller_saved(st, f"pn_{st.steps}")
        st.regs[0] = z3.BitVec(f"pn_r_{st.steps}", 64)
        return
    if target == "mako_sim_e2e_init":
        check_mem_access(st, st.regs[0], _E2E_SIZE, True, obligations, f"ei0_{st.pc:x}")
        clobber_caller_saved(st, f"ei_{st.steps}")
        return
    if target == "mako_sim_e2e_l1_step":
        check_mem_access(st, st.regs[0], _L1REF_SIZE, True, obligations, f"el0_{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"el2_{st.pc:x}")
        clobber_caller_saved(st, f"el_{st.steps}")
        res = z3.BitVec(f"el_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID,
                                   res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_derive_exec":
        check_mem_access(st, st.regs[0], _PCUR_SIZE, True, obligations, f"ed0_{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, True, obligations, f"ed5_{st.pc:x}")
        clobber_caller_saved(st, f"ed_{st.steps}")
        res = z3.BitVec(f"ed_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_build_proposal":
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ebp2_{st.pc:x}")
        check_mem_access(st, st.regs[5], _SGAM_SIZE, True, obligations, f"ebp5_{st.pc:x}")
        clobber_caller_saved(st, f"ebp_{st.steps}")
        res = z3.BitVec(f"ebp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == bv64(2),
                                   res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_drive_dispute":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"edd3_{st.pc:x}")
        clobber_caller_saved(st, f"edd_{st.steps}")
        res = z3.BitVec(f"edd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_finalize_bonds":
        check_mem_access(st, st.regs[0], _BLED_SIZE, True, obligations, f"efb0_{st.pc:x}")
        clobber_caller_saved(st, f"efb_{st.steps}")
        res = z3.BitVec(f"efb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_settle_game":
        check_mem_access(st, st.regs[0], _SGAM_SIZE, True, obligations, f"esg0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"esg1_{st.pc:x}")
        check_mem_access(st, st.regs[2], _BLED_SIZE, True, obligations, f"esg2_{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"esg5_{st.pc:x}")
        clobber_caller_saved(st, f"esg_{st.steps}")
        res = z3.BitVec(f"esg_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(1), res == bv64(2), res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_commit_epoch":
        check_mem_access(st, st.regs[0], _E2E_SIZE, True, obligations, f"ece0_{st.pc:x}")
        check_mem_access(st, st.regs[1], _L1REF_SIZE, False, obligations, f"ece1_{st.pc:x}")
        clobber_caller_saved(st, f"ece_{st.steps}")
        res = z3.BitVec(f"ece_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_run_epoch":
        check_mem_access(st, st.regs[0], _E2E_SIZE, True, obligations, f"ere0_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"ere1_{st.pc:x}")
        check_mem_access(st, st.regs[2], _L1REF_SIZE, True, obligations, f"ere2_{st.pc:x}")
        check_mem_access(st, st.regs[3], _PCUR_SIZE, True, obligations, f"ere3_{st.pc:x}")
        clobber_caller_saved(st, f"ere_{st.steps}")
        res = z3.BitVec(f"ere_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID,
                                   res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_e2e_run_seed":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ers2_{st.pc:x}")
        clobber_caller_saved(st, f"ers_{st.steps}")
        res = z3.BitVec(f"ers_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID,
                                   res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 1. mako_sim_e2e_init ---

def _setup_init(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(_E2E_SIZE), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_init",
    setup=_setup_init,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _A_BASE + bv64(_E2E_SEED), 8) == e.regs[1],
        load_le(r.mem, _A_BASE + bv64(_E2E_L1_BLOCK), 8) == bv64(1000),
        load_le(r.mem, _A_BASE + bv64(_E2E_L1_TS), 8) == bv64(1700000000),
        load_le(r.mem, _A_BASE + bv64(_E2E_ANCHOR_L2), 8) == bv64(0),
        load_le(r.mem, _A_BASE + bv64(_E2E_EPOCHS), 8) == bv64(0),
        load_le(r.mem, _A_BASE + bv64(_E2E_BAD_FINAL), 8) == bv64(0),
        load_le(r.mem, _A_BASE + bv64(_E2E_DIGEST), 8) == e.regs[1],
    ),
))


# --- 2. mako_sim_e2e_l1_step ---

def _setup_l1_step(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("l1_cur", _A_BASE, bv64(_L1REF_SIZE), True))
    st.regions.append(MemRegion("out_reorg", _B_BASE, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_l1_step",
    setup=_setup_l1_step,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
              r.regs[0] == _MAKO_ERR_CRYPTO),
        z3.Implies(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, _B_BASE, 8) == z3.If((e.regs[1] & bv64(7)) == bv64(7),
                                                bv64(1), bv64(0)),
        ),
    ),
))


# --- 3. mako_sim_e2e_derive_exec ---

def _setup_derive_exec(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[5] = _B_BASE
    st.regions.append(MemRegion("cur", _A_BASE, bv64(_PCUR_SIZE), True))
    st.regions.append(MemRegion("out_root", _B_BASE, bv64(32), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_derive_exec",
    setup=_setup_derive_exec,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 4. mako_sim_e2e_build_proposal ---

def _setup_build_prop(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regs[5] = _B_BASE
    st.regions.append(MemRegion("honest_root", _A_BASE, bv64(32), False))
    st.regions.append(MemRegion("out_game", _B_BASE, bv64(_SGAM_SIZE), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_build_proposal",
    setup=_setup_build_prop,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(2),
              r.regs[0] == _MAKO_ERR_INVALID),
        z3.Implies(
            z3.Or(r.regs[0] == bv64(1), r.regs[0] == bv64(2)),
            z3.And(
                load_le(r.mem, _B_BASE + bv64(_SGAM_GAME_TYPE), 8) == bv64(42),
                load_le(r.mem, _B_BASE + bv64(_SGAM_STATUS), 8) == bv64(0),
            ),
        ),
    ),
))


# --- 5. mako_sim_e2e_drive_dispute ---

def _setup_drive_dispute(st: SymState) -> None:
    st.regs[3] = _A_BASE
    st.regions.append(MemRegion("out_zk_fb", _A_BASE, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_drive_dispute",
    setup=_setup_drive_dispute,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_CRYPTO),
        z3.Implies(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, _A_BASE, 8) == (e.regs[2] & bv64(1)),
        ),
    ),
))


# --- 6. mako_sim_e2e_finalize_bonds ---

def _setup_fin_bonds(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("ledger", _A_BASE, bv64(_BLED_SIZE), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_finalize_bonds",
    setup=_setup_fin_bonds,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_CRYPTO),
))


# --- 7. mako_sim_e2e_settle_game ---

def _setup_settle_game(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[5] = _D_BASE
    st.regions.append(MemRegion("game", _A_BASE, bv64(_SGAM_SIZE), True))
    st.regions.append(MemRegion("honest_root", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("ledger", _C_BASE, bv64(_BLED_SIZE), True))
    st.regions.append(MemRegion("out_zk_fb", _D_BASE, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_settle_game",
    setup=_setup_settle_game,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(1), r.regs[0] == bv64(2), r.regs[0] == _MAKO_ERR_CRYPTO),
        z3.Implies(r.regs[0] == bv64(1),
                   load_le(r.mem, _A_BASE + bv64(_SGAM_STATUS), 8) == bv64(2)),
        z3.Implies(r.regs[0] == bv64(2),
                   load_le(r.mem, _A_BASE + bv64(_SGAM_STATUS), 8) == bv64(1)),
    ),
))


# --- 8. mako_sim_e2e_commit_epoch (Core Safety Theorems) ---

def _setup_commit_epoch(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(_E2E_SIZE), True))
    st.regions.append(MemRegion("l1_cur", _B_BASE, bv64(_L1REF_SIZE), False))


def _post_commit_epoch(e: SymState, r: SymState) -> z3.BoolRef:
    bf_in = load_le(e.mem, _A_BASE + bv64(_E2E_BAD_FINAL), 8)
    bf_out = load_le(r.mem, _A_BASE + bv64(_E2E_BAD_FINAL), 8)
    anc_in = load_le(e.mem, _A_BASE + bv64(_E2E_ANCHOR_L2), 8)
    anc_out = load_le(r.mem, _A_BASE + bv64(_E2E_ANCHOR_L2), 8)
    pk = e.regs[5]
    src = e.regs[6]
    return z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_CRYPTO),
        # Safety invariant 1: OK never increments bad_finalized and keeps anchor_l2 monotonic.
        z3.Implies(r.regs[0] == _MAKO_OK, z3.And(bf_out == bf_in, z3.UGE(anc_out, anc_in))),
        # Safety invariant 2: Unslashed Byzantine proposal ALWAYS fails closed & flags bad_final.
        z3.Implies(
            z3.And(pk == bv64(2), src != bv64(2)),
            z3.And(r.regs[0] == _MAKO_ERR_CRYPTO, bf_out == bf_in + bv64(1), anc_out == anc_in),
        ),
        # Safety invariant 3: Caught Byzantine proposal NEVER advances anchor_l2.
        z3.Implies(
            z3.And(pk == bv64(2), src == bv64(2)),
            z3.And(r.regs[0] == _MAKO_OK, anc_out == anc_in),
        ),
    )


register_spec(ProofSpec(
    name="mako_sim_e2e_commit_epoch",
    setup=_setup_commit_epoch,
    postcond=_post_commit_epoch,
))


# --- 9. mako_sim_e2e_run_epoch ---

def _setup_run_epoch(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[3] = _D_BASE
    st.regions.append(MemRegion("st", _A_BASE, bv64(_E2E_SIZE), True))
    st.regions.append(MemRegion("prng", _B_BASE, bv64(32), True))
    st.regions.append(MemRegion("l1_cur", _C_BASE, bv64(_L1REF_SIZE), True))
    st.regions.append(MemRegion("pcur", _D_BASE, bv64(_PCUR_SIZE), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_run_epoch",
    stack_limit=512,
    setup=_setup_run_epoch,
    call_handler=_e2e_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 10. mako_sim_e2e_run_seed ---

def _setup_out_dig(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regions.append(MemRegion("out_dig", _A_BASE, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_e2e_run_seed",
    stack_limit=720,
    setup=_setup_out_dig,
    call_handler=_e2e_call,
    loops=(
        LoopInvariant(
            label=".Lers_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 656, (19, 20, 21, 22)),
                st.regs[21] == _A_BASE,
                z3.ULE(st.regs[20], bv64(64)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=tuple(range(19)) + (20, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 11. mako_sim_e2e_swarm ---

register_spec(ProofSpec(
    name="mako_sim_e2e_swarm",
    setup=_setup_out_dig,
    call_handler=_e2e_call,
    loops=(
        LoopInvariant(
            label=".Lesw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[21] == _A_BASE,
                z3.ULE(st.regs[20], bv64(1024)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=tuple(range(19)) + (19, 20, 22, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))
