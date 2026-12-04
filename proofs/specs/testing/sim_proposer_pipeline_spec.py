"""Formal Z3 specifications for src/testing/sim/proposer_pipeline_dst.S.

Covers all 13 AArch64 functions with exact memory safety, AAPCS64 register & SP
preservation, loop termination variants, and end-to-end safety invariant proof:
`mako_sim_pipeline_run(...) == MAKO_OK ==> skipped_count == 0 && bond_leak == 0`.
"""

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_FULL = bv64(-14)
MAKO_ERR_CRYPTO = bv64(-15)

PIPED_SIZE = 128
PIPED_SEED = 0
PIPED_ROUNDS = 8
PIPED_DISPATCHED = 16
PIPED_COLLECTED = 24
PIPED_LAG_PAUSED = 32
PIPED_DISPUTES_WON = 40
PIPED_BONDS_RESOLVED = 48
PIPED_BONDS_UNLOCKED = 56
PIPED_BONDS_WITHDRAWN = 64
PIPED_LAST_CHECKPOINT = 72
PIPED_SKIPPED_COUNT = 80
PIPED_BOND_LEAK = 88
PIPED_DIGEST = 96

_BASE_A = bv64(0x4000_0000)
_BASE_B = bv64(0x4001_0000)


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


def _pipe_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_sim_pipe_init":
        dst = st.regs[0]
        check_mem_access(st, dst, 128, True, obligations, f"pinit_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, dst + bv64(PIPED_SKIPPED_COUNT), bv64(0), 8)
        st.mem = store_le(st.mem, dst + bv64(PIPED_BOND_LEAK), bv64(0), 8)
        return
    if target == "mako_sim_pipe_mix":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"pmix_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_pipe_seed_root":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"psrt_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_pipe_seed_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"psad_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_dgf_game_lookup_count":
        outp = st.regs[2]
        check_mem_access(st, outp, 8, True, obligations, f"dglc_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, outp, z3.BitVec(f"dglc_v_{st.steps}", 64), 8)
        st.regs[0] = z3.If(
            z3.BitVec(f"dglc_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_dgf_encode_extra_data":
        outp = st.regs[6]
        check_mem_access(st, st.regs[0], 128, True, obligations, f"dged0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"dged3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"dged4_0x{st.pc:x}")
        check_mem_access(st, outp, 8, True, obligations, f"dged6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, outp, z3.BitVec(f"dged_n_{st.steps}", 64), 8)
        st.regs[0] = z3.If(
            z3.BitVec(f"dged_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_dgf_encode_create_calldata":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"dgcc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"dgcc3_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 84, False, obligations, f"dgcc4_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 4, False, obligations, f"dgcc6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"dgcc_r_{st.steps}", 64)
        return
    if target == "mako_disp_select_l1_head":
        check_mem_access(st, st.regs[5], 32, False, obligations, f"dslh5_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 32, False, obligations, f"dslh6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"dslh_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target in ("mako_pwin_init", "mako_pwin_try_dispatch", "mako_pwin_apply_collect"):
        check_mem_access(st, st.regs[0], 64, True, obligations, f"pwin_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"pwin_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == MAKO_OK, r == MAKO_ERR_FULL, r == MAKO_ERR_INVALID))
        st.regs[0] = r
        return
    if target in (
        "mako_disp_classify_outcome", "mako_col_classify_poll", "mako_col_classify_submit",
    ):
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"cls_r_{st.steps}", 64)
        return
    if target == "mako_sim_pipe_check_create_cd":
        outp = st.regs[3]
        check_mem_access(st, outp, 8, True, obligations, f"ccdo_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, outp, z3.BitVec(f"ccdl_{st.steps}", 64), 8)
        st.regs[0] = z3.If(
            z3.BitVec(f"ccd_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_cadp_session_id":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"csid0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"csid2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"csid_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_cadp_encode_zk_dispute":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"czkd0_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 4, False, obligations, f"czkd4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 16, False, obligations, f"czkd5_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"czkd_r_{st.steps}", 64)
        return
    if target == "mako_cadp_build_dispute_call":
        check_mem_access(st, st.regs[0], 320, True, obligations, f"cbdc0_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 21, False, obligations, f"cbdc4_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 32, False, obligations, f"cbdc7_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"cbdc_r_{st.steps}", 64)
        return
    if target == "mako_cadp_submit_step":
        outp = st.regs[7]
        check_mem_access(st, st.regs[0], 64, True, obligations, f"csbs0_0x{st.pc:x}")
        check_mem_access(st, outp, 8, True, obligations, f"csbs7_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, outp, z3.BitVec(f"csbs_d_{st.steps}", 64), 8)
        st.regs[0] = z3.BitVec(f"csbs_r_{st.steps}", 64)
        return
    if target == "mako_sim_pipe_check_tx_submit":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"cts_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_INVALID,
        )
        return
    if target == "mako_sim_pipe_check_bond_ledger":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"cbl_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_CRYPTO,
        )
        return
    if target == "mako_sim_pipe_fill_bond_games":
        check_mem_access(st, st.regs[0], 384, True, obligations, f"pfbg0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"pfbg1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_cadp_plan_bond_batch":
        check_mem_access(st, st.regs[0], 384, False, obligations, f"cpbb0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"cpbb2_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 256, True, obligations, f"cpbb6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"cpbb_r_{st.steps}", 64)
        return
    if target == "mako_cadp_encode_bond_call":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"cebc0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"cebc_r_{st.steps}", 64)
        return
    if target == "mako_fdg_bond_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fbi0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"fbi1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_fdg_bond_deposit", "mako_fdg_bond_slash", "mako_fdg_bond_audit"):
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fbop_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"fbop_r_{st.steps}", 64)
        return
    if target == "mako_fdg_bond_settle":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"fbs0_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"fbs2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"fbs3_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"fbs_r_{st.steps}", 64)
        return
    if target in ("mako_prng_seed", "mako_prng_next"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"prng_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"prng_r_{st.steps}", 64)
        return
    if target in ("mako_sim_pipe_step_dispatch", "mako_sim_pipe_step_collect",
                  "mako_sim_pipe_round"):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"pstep0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"pstep1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"pstep_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == MAKO_OK, r == MAKO_ERR_INVALID, r == MAKO_ERR_CRYPTO))
        st.regs[0] = r
        return
    if target in ("mako_sim_pipe_step_challenge", "mako_sim_pipe_step_bonds"):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"pstcb0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"pstcb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == MAKO_OK, r == MAKO_ERR_INVALID, r == MAKO_ERR_CRYPTO))
        st.regs[0] = r
        return
    if target == "mako_sim_pipeline_run":
        check_mem_access(st, st.regs[2], 128, True, obligations, f"prun2_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        r = z3.BitVec(f"prun_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == MAKO_OK, r == MAKO_ERR_INVALID, r == MAKO_ERR_CRYPTO))
        st.regs[0] = r
        return
    raise AssertionError(f"unexpected call target {target}")


# 1. mako_sim_pipe_init
def _setup_init(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("st", _BASE_A, bv64(PIPED_SIZE), True))


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, _BASE_A + bv64(PIPED_SEED), 8) == e.regs[1],
        load_le(st.mem, _BASE_A + bv64(PIPED_ROUNDS), 8) == bv64(0),
        load_le(st.mem, _BASE_A + bv64(PIPED_SKIPPED_COUNT), 8) == bv64(0),
        load_le(st.mem, _BASE_A + bv64(PIPED_BOND_LEAK), 8) == bv64(0),
        load_le(st.mem, _BASE_A + bv64(PIPED_DIGEST), 8)
        == (bv64(0x504950459E3779B9) ^ e.regs[1]),
    )


register_spec(ProofSpec(name="mako_sim_pipe_init", setup=_setup_init, postcond=_post_init))


# 2. mako_sim_pipe_mix
def _setup_mix(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("st", _BASE_A, bv64(PIPED_SIZE), True))


def _post_mix(e: SymState, st: SymState) -> z3.BoolRef:
    d0 = load_le(e.mem, _BASE_A + bv64(PIPED_DIGEST), 8)
    x = d0 ^ e.regs[1]
    x = z3.RotateRight(x, 19) + e.regs[2]
    x = x ^ z3.LShR(x, 13)
    return load_le(st.mem, _BASE_A + bv64(PIPED_DIGEST), 8) == x


register_spec(ProofSpec(name="mako_sim_pipe_mix", setup=_setup_mix, postcond=_post_mix))


# 3. mako_sim_pipe_seed_root
def _setup_seed_root(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("out32", _BASE_A, bv64(32), True))


register_spec(ProofSpec(
    name="mako_sim_pipe_seed_root",
    setup=_setup_seed_root,
    postcond=lambda e, st: load_le(st.mem, _BASE_A, 8) == (e.regs[1] | bv64(1)),
))


# 4. mako_sim_pipe_seed_addr
def _setup_seed_addr(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("out20", _BASE_A, bv64(20), True))


register_spec(ProofSpec(
    name="mako_sim_pipe_seed_addr",
    setup=_setup_seed_addr,
    postcond=lambda e, st: load_le(st.mem, _BASE_A, 8) == (e.regs[1] | bv64(1)),
))


# 5. mako_sim_pipe_check_create_cd
def _setup_check_cd(st: SymState) -> None:
    st.regs[3] = _BASE_A
    st.regions.append(MemRegion("out_len", _BASE_A, bv64(8), True))


register_spec(ProofSpec(
    name="mako_sim_pipe_check_create_cd",
    stack_limit=768,
    setup=_setup_check_cd,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
))


# 6. mako_sim_pipe_step_dispatch
def _setup_st_win(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("st", _BASE_A, bv64(PIPED_SIZE), True))
    st.regions.append(MemRegion("win", _BASE_B, bv64(64), True))


register_spec(ProofSpec(
    name="mako_sim_pipe_step_dispatch",
    setup=_setup_st_win,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
))


# 7. mako_sim_pipe_step_collect
register_spec(ProofSpec(
    name="mako_sim_pipe_step_collect",
    setup=_setup_st_win,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            z3.And(
                st.regs[0] == MAKO_OK,
                e.regs[3] != bv64(1),
                e.regs[3] != bv64(2),
            ),
            load_le(st.mem, _BASE_A + bv64(PIPED_LAST_CHECKPOINT), 8) == e.regs[2],
        ),
    ),
))


# 8. mako_sim_pipe_step_challenge
def _setup_st_only(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("st", _BASE_A, bv64(PIPED_SIZE), True))


register_spec(ProofSpec(
    name="mako_sim_pipe_step_challenge",
    stack_limit=768,
    setup=_setup_st_only,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(e.regs[2] == bv64(0), st.regs[0] == MAKO_OK),
    ),
))


# 9. mako_sim_pipe_fill_bond_games
def _setup_fill_bg(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("games", _BASE_A, bv64(384), True))
    st.regions.append(MemRegion("claim_addr", _BASE_B, bv64(20), False))


register_spec(ProofSpec(
    name="mako_sim_pipe_fill_bond_games",
    setup=_setup_fill_bg,
    postcond=lambda e, st: z3.And(
        load_le(st.mem, _BASE_A + bv64(56), 8) == bv64(0),
        load_le(st.mem, _BASE_A + bv64(88), 8) == bv64(1),
        load_le(st.mem, _BASE_A + bv64(128 + 56), 8) == bv64(1),
        load_le(st.mem, _BASE_A + bv64(128 + 96), 8) == bv64(0),
        load_le(st.mem, _BASE_A + bv64(256 + 96), 8) == bv64(1),
        load_le(st.mem, _BASE_A + bv64(256 + 120), 8) == bv64(1000),
    ),
))


# 10. mako_sim_pipe_step_bonds
register_spec(ProofSpec(
    name="mako_sim_pipe_step_bonds",
    stack_limit=1024,
    setup=_setup_st_only,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_CRYPTO),
))


# 8b. mako_sim_pipe_check_tx_submit
register_spec(ProofSpec(
    name="mako_sim_pipe_check_tx_submit",
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID),
))


# 10b. mako_sim_pipe_check_bond_ledger
register_spec(ProofSpec(
    name="mako_sim_pipe_check_bond_ledger",
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_CRYPTO),
))


# 11. mako_sim_pipe_round
register_spec(ProofSpec(
    name="mako_sim_pipe_round",
    setup=_setup_st_win,
    call_handler=_pipe_call,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID, st.regs[0] == MAKO_ERR_CRYPTO,
    ),
))


# 12. mako_sim_pipeline_run
def _setup_run(st: SymState) -> None:
    st.regs[2] = _BASE_A
    st.regions.append(MemRegion("out_st", _BASE_A, bv64(PIPED_SIZE), True))


def _inv_run(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 160, (19, 20, 21, 22)),
        st.regs[19] == _BASE_A,
        z3.UGE(st.regs[20], bv64(1)),
        z3.ULE(st.regs[20], bv64(64)),
        z3.ULE(st.regs[21], st.regs[20]),
    )


def _var_run(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20] - st.regs[21]


def _post_run(e: SymState, st: SymState) -> z3.BoolRef:
    skipped = load_le(st.mem, _BASE_A + bv64(PIPED_SKIPPED_COUNT), 8)
    leak = load_le(st.mem, _BASE_A + bv64(PIPED_BOND_LEAK), 8)
    return z3.And(
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_CRYPTO,
        ),
        z3.Implies(st.regs[0] == MAKO_OK, z3.And(skipped == bv64(0), leak == bv64(0))),
    )


register_spec(ProofSpec(
    name="mako_sim_pipeline_run",
    setup=_setup_run,
    call_handler=_pipe_call,
    loops=[
        LoopInvariant(
            label=".Lspru_loop",
            invariant=_inv_run,
            variant=_var_run,
            havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        16, 17, 18, 19, 20, 21, 22, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        ),
    ],
    postcond=_post_run,
))


# 13. mako_sim_pipeline_swarm
def _setup_swarm(st: SymState) -> None:
    st.regs[2] = _BASE_A
    st.regions.append(MemRegion("out_dig", _BASE_A, bv64(8), True))


def _inv_swarm(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 192, (19, 20, 21, 22)),
        st.regs[21] == _BASE_A,
        z3.ULE(st.regs[20], bv64(1024)),
    )


def _var_swarm(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20]


register_spec(ProofSpec(
    name="mako_sim_pipeline_swarm",
    setup=_setup_swarm,
    call_handler=_pipe_call,
    loops=[
        LoopInvariant(
            label=".Lspsw_loop",
            invariant=_inv_swarm,
            variant=_var_swarm,
            havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        16, 17, 18, 19, 20, 21, 22, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        ),
    ],
    postcond=lambda e, st: z3.Or(
        st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID, st.regs[0] == MAKO_ERR_CRYPTO,
    ),
))
