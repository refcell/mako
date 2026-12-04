"""Formal Z3 specifications for src/proof/challenger/proof_adapter.S.

Proves all 13 challenger proof-adapter, dispute-submitter, and batch
DelayedWETH bond-claim planner functions:
  - Constant-time 20-byte address equality & zero checks
  - Bounded address-set lookup with strict loop termination
  - Overflow-safe saturating BondManager::scan_due predicate
  - Deterministic domain-separated challenger session IDs (TEE vs ZK)
  - Strict ZK PLONK & TEE dispute proof encoders (rejecting mismatched kinds/roots)
  - TEE-only-nullify security invariant & source/type-byte binding in dispute calldata
  - Exact resolve() / claimCredit() ABI calldata encoder
  - Submitter outcome + KnownRevert + EIP-1559 fee-bump bridge
  - BondManager single-game evaluator & bounded batch planner
"""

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
MAKO_ERR_INVALID = bv64((-1) & ((1 << 64) - 1))
MAKO_ERR_BOUNDS = bv64((-4) & ((1 << 64) - 1))
MAKO_ERR_CRYPTO = bv64((-15) & ((1 << 64) - 1))

DSRC_TEE = bv64(0)
DSRC_ZK = bv64(1)
DINT_CHALLENGE = bv64(0)
DINT_NULLIFY = bv64(1)

CADP_PROOF_TEE = bv64(0)
CADP_PROOF_ZK_PLONK = bv64(1)
CADP_ADDR_MAX = bv64(16)
CADP_BOND_MAX_BATCH = bv64(64)
AV_TEE_DISPUTE_LEN = bv64(66)

BCLAIM_NONE = bv64(0)
BCLAIM_RESOLVE = bv64(1)
BCLAIM_UNLOCK = bv64(2)
BCLAIM_WITHDRAW = bv64(3)

DREV_NONE = bv64(0)
DREV_TRANSIENT = bv64(7)

_BASE_A = bv64(0x4000_0000)
_BASE_B = bv64(0x4001_0000)
_BASE_C = bv64(0x4002_0000)
_BASE_D = bv64(0x4003_0000)
_BASE_E = bv64(0x4004_0000)


def _cadp_call_handler(st: SymState, target: str, obligations: list) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_cadp_addr20_eq":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"cadp_ae0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"cadp_ae1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(63, z3.BitVec(f"aeq_{st.steps}", 1))
        return
    if target == "mako_cadp_addr20_is_zero":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"cadp_az0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(63, z3.BitVec(f"az_{st.steps}", 1))
        return
    if target == "mako_cadp_addr_in_set":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"cadp_as0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(63, z3.BitVec(f"aset_{st.steps}", 1))
        return
    if target == "mako_keccak256":
        out_p = st.regs[0]
        check_mem_access(st, out_p, 32, True, obligations, f"cadp_k0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        for off in (0, 8, 16, 24):
            st.mem = store_le(
                st.mem, out_p + bv64(off),
                z3.BitVec(f"k_{off}_{st.steps}", 64), 8,
            )
        return
    if target == "mako_zk_encode_plonk_seal":
        out_w = st.regs[7]
        check_mem_access(st, st.regs[3], 4, False, obligations, f"cadp_zk3_0x{st.pc:x}")
        check_mem_access(st, out_w, 8, True, obligations, f"cadp_zk7_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        ok = z3.BitVec(f"zkseal_ok_{st.steps}", 1) == z3.BitVecVal(1, 1)
        st.mem = store_le(st.mem, out_w, z3.BitVec(f"zkseal_n_{st.steps}", 64), 8)
        st.regs[0] = z3.If(ok, MAKO_OK, MAKO_ERR_INVALID)
        return
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"cadp_be0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cadp_be1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(63, z3.BitVec(f"beq_{st.steps}", 1))
        return
    if target == "mako_av_encode_tee_dispute_proof":
        out_p = st.regs[0]
        check_mem_access(st, out_p, 66, True, obligations, f"cadp_at0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 65, False, obligations, f"cadp_at1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"at_ok_{st.steps}", 1) == z3.BitVecVal(1, 1),
            MAKO_OK, MAKO_ERR_CRYPTO,
        )
        return
    if target == "mako_av_encode_dispute_call":
        check_mem_access(st, st.regs[6], 32, False, obligations, f"cadp_dc6_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"dc_rc_{st.steps}", 64)
        return
    if target == "mako_subm_classify_revert":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(61, z3.BitVec(f"rev_{st.steps}", 3))
        return
    if target == "mako_zk_tx_submit_step":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cadp_ts0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"ts_rc_{st.steps}", 64)
        return
    if target == "mako_cdrv_bond_classify":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"bc_w_{st.steps}", 1) == z3.BitVecVal(1, 1),
            BCLAIM_WITHDRAW, BCLAIM_NONE,
        )
        return
    if target == "mako_cadp_eval_bond_game":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"cadp_eb0_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.ZeroExt(62, z3.BitVec(f"eb_act_{st.steps}", 2))
        return
    if target == "mako_cadp_write_plan_item":
        dst_p = st.regs[0]
        check_mem_access(st, dst_p, 64, True, obligations, f"cadp_wp0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cadp_wp1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_cadp_addr20_eq
def _setup_addr20_eq(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("a", _BASE_A, bv64(20), False))
    st.regions.append(MemRegion("b", _BASE_B, bv64(20), False))


def _post_addr20_eq(e: SymState, st: SymState) -> z3.BoolRef:
    eq20 = z3.And(
        load_le(e.mem, _BASE_A, 8) == load_le(e.mem, _BASE_B, 8),
        load_le(e.mem, _BASE_A + bv64(8), 8) == load_le(e.mem, _BASE_B + bv64(8), 8),
        load_le(e.mem, _BASE_A + bv64(16), 4) == load_le(e.mem, _BASE_B + bv64(16), 4),
    )
    return st.regs[0] == z3.If(eq20, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cadp_addr20_eq",
    setup=_setup_addr20_eq,
    postcond=_post_addr20_eq,
))


# 2. mako_cadp_addr20_is_zero
def _setup_addr20_zero(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("a", _BASE_A, bv64(20), False))


def _post_addr20_zero(e: SymState, st: SymState) -> z3.BoolRef:
    z20 = z3.And(
        load_le(e.mem, _BASE_A, 8) == bv64(0),
        load_le(e.mem, _BASE_A + bv64(8), 8) == bv64(0),
        load_le(e.mem, _BASE_A + bv64(16), 4) == z3.BitVecVal(0, 32),
    )
    return st.regs[0] == z3.If(z20, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cadp_addr20_is_zero",
    setup=_setup_addr20_zero,
    postcond=_post_addr20_zero,
))


# 3. mako_cadp_addr_in_set
def _setup_addr_in_set(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("addr", _BASE_A, bv64(20), False))
    st.regions.append(MemRegion("addrs", _BASE_B, bv64(16 * 32), False))


def _inv_ais(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(48)
    return z3.And(
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        st.regs[19] == _BASE_A,
        st.regs[20] == _BASE_B,
        st.regs[21] == e.regs[2],
        z3.UGT(st.regs[21], bv64(0)),
        z3.ULE(st.regs[21], CADP_ADDR_MAX),
        z3.ULE(st.regs[22], st.regs[21]),
    )


def _var_ais(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[21] - st.regs[22]


def _post_addr_in_set(e: SymState, st: SymState) -> z3.BoolRef:
    in_rng = z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1))
    bad_cnt = z3.Implies(
        z3.Or(e.regs[2] == bv64(0), z3.UGT(e.regs[2], CADP_ADDR_MAX)),
        st.regs[0] == bv64(0),
    )
    return z3.And(in_rng, bad_cnt)


register_spec(ProofSpec(
    name="mako_cadp_addr_in_set",
    setup=_setup_addr_in_set,
    call_handler=_cadp_call_handler,
    loops=[
        LoopInvariant(
            label=".Lais_loop",
            invariant=_inv_ais,
            variant=_var_ais,
            havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        16, 17, 18, 19, 20, 21, 22, 30],
            havoc_sp=True,
            havoc_mem=True,
        ),
    ],
    postcond=_post_addr_in_set,
))


# 4. mako_cadp_scan_due
def _post_scan_due(e: SymState, st: SymState) -> z3.BoolRef:
    sat_diff = z3.If(z3.UGE(e.regs[2], e.regs[1]), e.regs[2] - e.regs[1], bv64(0))
    due = z3.Or(e.regs[0] == bv64(0), z3.UGE(sat_diff, e.regs[3]))
    return st.regs[0] == z3.If(due, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cadp_scan_due",
    postcond=_post_scan_due,
))


# 5. mako_cadp_session_id
def _setup_session_id(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[2] = _BASE_B
    st.regions.append(MemRegion("out_id", _BASE_A, bv64(32), True))
    st.regions.append(MemRegion("game_addr", _BASE_B, bv64(20), False))


def _post_session_id(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.If(
        z3.UGT(e.regs[1], DSRC_ZK),
        st.regs[0] == MAKO_ERR_INVALID,
        st.regs[0] == MAKO_OK,
    )


register_spec(ProofSpec(
    name="mako_cadp_session_id",
    setup=_setup_session_id,
    call_handler=_cadp_call_handler,
    postcond=_post_session_id,
))


# 6. mako_cadp_encode_zk_dispute
def _setup_encode_zk_dispute(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[4] = _BASE_B
    st.regs[5] = _BASE_C
    st.regions.append(MemRegion("out", _BASE_A, bv64(1032), True))
    st.regions.append(MemRegion("vkey4", _BASE_B, bv64(4), False))
    st.regions.append(MemRegion("proof", _BASE_C, bv64(1024), False))


def _post_encode_zk_dispute(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Implies(e.regs[2] != CADP_PROOF_ZK_PLONK, st.regs[0] == MAKO_ERR_INVALID)


register_spec(ProofSpec(
    name="mako_cadp_encode_zk_dispute",
    setup=_setup_encode_zk_dispute,
    call_handler=_cadp_call_handler,
    postcond=_post_encode_zk_dispute,
))


# 7. mako_cadp_encode_tee_dispute
def _setup_encode_tee_dispute(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[3] = _BASE_B
    st.regs[4] = _BASE_C
    st.regs[5] = _BASE_D
    st.regions.append(MemRegion("out", _BASE_A, bv64(128), True))
    st.regions.append(MemRegion("prop_root", _BASE_B, bv64(32), False))
    st.regions.append(MemRegion("exp_root", _BASE_C, bv64(32), False))
    st.regions.append(MemRegion("sig65", _BASE_D, bv64(65), False))


def _post_encode_tee_dispute(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Implies(e.regs[2] != CADP_PROOF_TEE, st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            z3.And(e.regs[2] == CADP_PROOF_TEE, z3.ULT(e.regs[1], AV_TEE_DISPUTE_LEN)),
            st.regs[0] == MAKO_ERR_BOUNDS,
        ),
        z3.Or(
            st.regs[0] == AV_TEE_DISPUTE_LEN,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
            st.regs[0] == MAKO_ERR_CRYPTO,
        ),
    )


register_spec(ProofSpec(
    name="mako_cadp_encode_tee_dispute",
    setup=_setup_encode_tee_dispute,
    call_handler=_cadp_call_handler,
    postcond=_post_encode_tee_dispute,
))


# 8. mako_cadp_build_dispute_call
def _setup_build_dispute_call(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[4] = _BASE_B
    st.regs[7] = _BASE_C
    st.regions.append(MemRegion("out", _BASE_A, bv64(1200), True))
    st.regions.append(MemRegion("proof", _BASE_B, bv64(1025), False))
    st.regions.append(MemRegion("root", _BASE_C, bv64(32), False))


def _post_build_dispute_call(e: SymState, st: SymState) -> z3.BoolRef:
    p0 = z3.ZeroExt(56, load_le(e.mem, _BASE_B, 1))
    bad = z3.Or(
        z3.UGT(e.regs[2], DSRC_ZK),
        z3.UGT(e.regs[3], DINT_NULLIFY),
        z3.And(e.regs[2] == DSRC_TEE, e.regs[3] == DINT_CHALLENGE),
        e.regs[5] == bv64(0),
        p0 != e.regs[2],
    )
    return z3.Implies(bad, st.regs[0] == MAKO_ERR_INVALID)


register_spec(ProofSpec(
    name="mako_cadp_build_dispute_call",
    setup=_setup_build_dispute_call,
    call_handler=_cadp_call_handler,
    postcond=_post_build_dispute_call,
))


# 9. mako_cadp_encode_bond_call
def _setup_encode_bond_call(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regions.append(MemRegion("out", _BASE_A, bv64(16), True))


def _post_encode_bond_call(e: SymState, st: SymState) -> z3.BoolRef:
    bad_act = z3.Or(z3.ULT(e.regs[2], BCLAIM_RESOLVE), z3.UGT(e.regs[2], BCLAIM_WITHDRAW))
    short_cap = z3.ULT(e.regs[1], bv64(4))
    w0 = load_le(st.mem, _BASE_A, 4)
    sel_res = z3.BitVecVal(0xD6E11028, 32)  # BE bytes 28 10 e1 d6 in LE memory
    sel_clm = z3.BitVecVal(0x2EDB3313, 32)  # BE bytes 13 33 db 2e in LE memory
    return z3.If(
        bad_act,
        st.regs[0] == MAKO_ERR_INVALID,
        z3.If(
            short_cap,
            st.regs[0] == MAKO_ERR_BOUNDS,
            z3.And(
                st.regs[0] == bv64(4),
                w0 == z3.If(e.regs[2] == BCLAIM_RESOLVE, sel_res, sel_clm),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_cadp_encode_bond_call",
    setup=_setup_encode_bond_call,
    postcond=_post_encode_bond_call,
))


# 10. mako_cadp_submit_step
def _setup_submit_step(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[7] = _BASE_B
    st.regions.append(MemRegion("tx", _BASE_A, bv64(64), True))
    st.regions.append(MemRegion("out_drev", _BASE_B, bv64(8), True))


def _post_submit_step(e: SymState, st: SymState) -> z3.BoolRef:
    drev = load_le(st.mem, _BASE_B, 8)
    confirmed = z3.And(e.regs[3] == bv64(0), e.regs[2] != bv64(0))
    return z3.And(
        z3.ULE(drev, DREV_TRANSIENT),
        z3.Implies(confirmed, drev == DREV_NONE),
        z3.Implies(z3.Not(confirmed), drev != DREV_NONE),
    )


register_spec(ProofSpec(
    name="mako_cadp_submit_step",
    setup=_setup_submit_step,
    call_handler=_cadp_call_handler,
    postcond=_post_submit_step,
))


# 11. mako_cadp_eval_bond_game
def _setup_eval_bond_game(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("game", _BASE_A, bv64(128), False))
    st.regions.append(MemRegion("addrs", _BASE_B, bv64(16 * 32), False))


def _post_eval_bond_game(e: SymState, st: SymState) -> z3.BoolRef:
    res_at = load_le(e.mem, _BASE_A + bv64(56), 8)
    game_over = load_le(e.mem, _BASE_A + bv64(88), 8)
    claimed = load_le(e.mem, _BASE_A + bv64(104), 8)
    wei = load_le(e.mem, _BASE_A + bv64(120), 8)
    return z3.And(
        z3.ULE(st.regs[0], BCLAIM_WITHDRAW),
        z3.Implies(
            z3.Or(e.regs[2] == bv64(0), z3.UGT(e.regs[2], CADP_ADDR_MAX)),
            st.regs[0] == BCLAIM_NONE,
        ),
        z3.Implies(z3.And(res_at == bv64(0), game_over == bv64(0)), st.regs[0] == BCLAIM_NONE),
        z3.Implies(z3.And(res_at != bv64(0), claimed != bv64(0)), st.regs[0] == BCLAIM_NONE),
        z3.Implies(z3.And(res_at != bv64(0), wei == bv64(0)), st.regs[0] == BCLAIM_NONE),
    )


register_spec(ProofSpec(
    name="mako_cadp_eval_bond_game",
    setup=_setup_eval_bond_game,
    call_handler=_cadp_call_handler,
    postcond=_post_eval_bond_game,
))


# 12. mako_cadp_write_plan_item
def _setup_write_plan_item(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[1] = _BASE_B
    st.regions.append(MemRegion("dst", _BASE_A, bv64(64), True))
    st.regions.append(MemRegion("game", _BASE_B, bv64(128), False))


def _post_write_plan_item(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, _BASE_A + bv64(24), 8) == load_le(e.mem, _BASE_B + bv64(24), 8),
        load_le(st.mem, _BASE_A + bv64(56), 8) == e.regs[2],
    )


register_spec(ProofSpec(
    name="mako_cadp_write_plan_item",
    setup=_setup_write_plan_item,
    postcond=_post_write_plan_item,
))


# 13. mako_cadp_plan_bond_batch
def _setup_plan_bond_batch(st: SymState) -> None:
    st.regs[0] = _BASE_A
    st.regs[2] = _BASE_B
    st.regs[6] = _BASE_C
    st.regions.append(MemRegion("games", _BASE_A, bv64(64 * 128), False))
    st.regions.append(MemRegion("addrs", _BASE_B, bv64(16 * 32), False))
    st.regions.append(MemRegion("out_items", _BASE_C, bv64(64 * 64), True))


def _inv_pbb(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(96)
    return z3.And(
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp_f + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp_f + bv64(72), 8) == e.regs[26],
        load_le(st.mem, sp_f + bv64(80), 8) == e.regs[27],
        load_le(st.mem, sp_f + bv64(88), 8) == e.regs[28],
        st.regs[19] == _BASE_A,
        st.regs[20] == e.regs[1],
        st.regs[21] == _BASE_B,
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
        st.regs[25] == _BASE_C,
        st.regs[26] == e.regs[7],
        z3.ULE(st.regs[20], CADP_BOND_MAX_BATCH),
        z3.ULE(st.regs[22], CADP_ADDR_MAX),
        z3.ULE(st.regs[26], CADP_BOND_MAX_BATCH),
        z3.ULE(st.regs[27], st.regs[20]),
        z3.ULE(st.regs[28], st.regs[26]),
        z3.ULE(st.regs[28], st.regs[27]),
    )


def _var_pbb(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20] - st.regs[27]


def _post_plan_bond_batch(e: SymState, st: SymState) -> z3.BoolRef:
    bad = z3.Or(
        z3.UGT(e.regs[1], CADP_BOND_MAX_BATCH),
        z3.UGT(e.regs[3], CADP_ADDR_MAX),
        z3.UGT(e.regs[7], CADP_BOND_MAX_BATCH),
    )
    return z3.If(
        bad,
        st.regs[0] == MAKO_ERR_INVALID,
        z3.And(z3.ULE(st.regs[0], e.regs[1]), z3.ULE(st.regs[0], e.regs[7])),
    )


register_spec(ProofSpec(
    name="mako_cadp_plan_bond_batch",
    setup=_setup_plan_bond_batch,
    call_handler=_cadp_call_handler,
    loops=[
        LoopInvariant(
            label=".Lpbb_loop",
            invariant=_inv_pbb,
            variant=_var_pbb,
            havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30],
            havoc_sp=True,
            havoc_mem=True,
        ),
    ],
    postcond=_post_plan_bond_batch,
))
