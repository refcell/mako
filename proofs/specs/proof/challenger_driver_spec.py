"""Formal specifications for src/proof/challenger/driver.S (challenger dispute-attempt
lifecycle manager, TEE->ZK fallback & retry state machine, bond-claim classifier,
and bounded FIFO ignored-games ring buffer).
"""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec

u64 = bv64

MAKO_OK = 0
MAKO_ERR_INVALID = -1 & ((1 << 64) - 1)

FDG_IN_PROGRESS = 0
DINT_CHALLENGE = 0
DINT_NULLIFY = 1
DSRC_TEE = 0
DSRC_ZK = 1

DPH_AWAITING_PROVER = 0
DPH_READY = 1
DPH_NEEDS_REPROVE = 2
DPH_DROPPED = 3
DPH_IGNORED = 4

DACT_IDLE = 0
DACT_POLL_PROVER = 1
DACT_CHECK_CHAIN = 2
DACT_SUBMIT = 3
DACT_REPROVE = 4
DACT_DROP = 5
DACT_IGNORE = 6

DA_FLG_HAS_ZK_FALLBACK = 1
DA_FLG_FB_CHALLENGE = 2
DA_FLG_PROVER_POLLED = 4
DA_FLG_CHAIN_CHECKED = 8

DREV_NONE = 0
DREV_ALREADY_PROVEN = 2
DREV_L1_TOO_OLD = 3
DREV_INVALID_PARENT = 4
DREV_INVALID_SIGNER = 5
DREV_INVALID_PROOF = 6

BCLAIM_NONE = 0
BCLAIM_RESOLVE = 1
BCLAIM_UNLOCK = 2
BCLAIM_WITHDRAW = 3

ATT_BASE = 0x100000
RING_BASE = 0x200000
LEN_BASE = 0x300000
HEAD_BASE = 0x300100


def _att_setup(st):
    st.regs[0] = u64(ATT_BASE)
    st.regions.append(MemRegion("attempt", u64(ATT_BASE), u64(64), True))


# 1. mako_cdrv_attempt_init
def _post_init(s0, st):
    src, intent, flg = s0.regs[2], s0.regs[3], s0.regs[5]
    bad = z3.Or(
        z3.UGT(src, u64(DSRC_ZK)),
        z3.UGT(intent, u64(DINT_NULLIFY)),
        z3.And(src == u64(DSRC_TEE), intent == u64(DINT_CHALLENGE)),
    )
    ok_post = z3.And(
        st.regs[0] == u64(MAKO_OK),
        load_le(st.mem, u64(ATT_BASE + 0), 8) == s0.regs[1],
        load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_AWAITING_PROVER),
        load_le(st.mem, u64(ATT_BASE + 16), 8) == src,
        load_le(st.mem, u64(ATT_BASE + 24), 8) == intent,
        load_le(st.mem, u64(ATT_BASE + 32), 8) == s0.regs[4],
        load_le(st.mem, u64(ATT_BASE + 40), 8) == u64(0),
        load_le(st.mem, u64(ATT_BASE + 48), 8) == u64(0),
        load_le(st.mem, u64(ATT_BASE + 56), 8) == (flg & u64(3)),
    )
    return z3.If(bad, st.regs[0] == u64(MAKO_ERR_INVALID), ok_post)


register_spec(ProofSpec(
    name="mako_cdrv_attempt_init",
    setup=_att_setup,
    postcond=_post_init,
))


# 2. mako_cdrv_attempt_need
def _post_need(s0, st):
    now, max_dur = s0.regs[1], s0.regs[2]
    phase = load_le(s0.mem, u64(ATT_BASE + 8), 8)
    started = load_le(s0.mem, u64(ATT_BASE + 32), 8)
    flags = load_le(s0.mem, u64(ATT_BASE + 56), 8)
    timed_out = z3.And(z3.UGE(now, started), z3.UGT(now - started, max_dur))
    polled = (flags & u64(DA_FLG_PROVER_POLLED)) != u64(0)
    checked = (flags & u64(DA_FLG_CHAIN_CHECKED)) != u64(0)
    await_ret = z3.If(
        timed_out,
        u64(DACT_CHECK_CHAIN),
        z3.If(polled, u64(DACT_IDLE), u64(DACT_POLL_PROVER)),
    )
    chain_ret = z3.If(
        z3.UGT(phase, u64(DPH_NEEDS_REPROVE)),
        u64(DACT_IDLE),
        z3.If(checked, u64(DACT_IDLE), u64(DACT_CHECK_CHAIN)),
    )
    exp = z3.If(
        phase == u64(DPH_DROPPED),
        u64(DACT_DROP),
        z3.If(
            phase == u64(DPH_IGNORED),
            u64(DACT_IGNORE),
            z3.If(phase == u64(DPH_AWAITING_PROVER), await_ret, chain_ret),
        ),
    )
    to_post = z3.Implies(
        z3.And(phase == u64(DPH_AWAITING_PROVER), timed_out),
        load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_NEEDS_REPROVE),
    )
    return z3.And(st.regs[0] == exp, to_post)


register_spec(ProofSpec(
    name="mako_cdrv_attempt_need",
    setup=_att_setup,
    postcond=_post_need,
))


# 3. mako_cdrv_apply_prover
def _post_prover(s0, st):
    pstat = s0.regs[1]
    phase = load_le(s0.mem, u64(ATT_BASE + 8), 8)
    flags = load_le(s0.mem, u64(ATT_BASE + 56), 8)
    active = z3.And(
        phase == u64(DPH_AWAITING_PROVER),
        z3.Or(pstat == u64(1), pstat == u64(2)),
    )
    new_ph = z3.If(pstat == u64(1), u64(DPH_READY), u64(DPH_NEEDS_REPROVE))
    return z3.If(
        active,
        z3.And(
            st.regs[0] == u64(DACT_CHECK_CHAIN),
            load_le(st.mem, u64(ATT_BASE + 8), 8) == new_ph,
            load_le(st.mem, u64(ATT_BASE + 56), 8) == (flags & u64(~DA_FLG_CHAIN_CHECKED)),
        ),
        st.regs[0] == u64(DACT_IDLE),
    )


register_spec(ProofSpec(
    name="mako_cdrv_apply_prover",
    setup=_att_setup,
    postcond=_post_prover,
))


# 4. mako_cdrv_apply_chain
def _post_chain(s0, st):
    gstat, tee_p, zk_p, max_r = s0.regs[1], s0.regs[2], s0.regs[3], s0.regs[4]
    phase = load_le(s0.mem, u64(ATT_BASE + 8), 8)
    src = load_le(s0.mem, u64(ATT_BASE + 16), 8)
    intent = load_le(s0.mem, u64(ATT_BASE + 24), 8)
    pr = load_le(s0.mem, u64(ATT_BASE + 40), 8)
    flags = load_le(s0.mem, u64(ATT_BASE + 56), 8)
    in_phase = z3.Or(phase == u64(DPH_READY), phase == u64(DPH_NEEDS_REPROVE))
    resolved = z3.Or(
        gstat != u64(FDG_IN_PROGRESS),
        z3.And(intent == u64(DINT_CHALLENGE), zk_p != u64(0)),
        z3.And(intent != u64(DINT_CHALLENGE), (tee_p | zk_p) == u64(0)),
    )
    has_fb = (flags & u64(DA_FLG_HAS_ZK_FALLBACK)) != u64(0)
    reprove_ok = z3.If(src == u64(DSRC_TEE), has_fb, z3.ULT(pr, max_r))
    exp = z3.If(
        z3.Not(in_phase),
        u64(DACT_IDLE),
        z3.If(
            resolved,
            u64(DACT_DROP),
            z3.If(
                phase == u64(DPH_READY),
                u64(DACT_SUBMIT),
                z3.If(reprove_ok, u64(DACT_REPROVE), u64(DACT_DROP)),
            ),
        ),
    )
    drop_ph = z3.Implies(
        exp == u64(DACT_DROP),
        load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_DROPPED),
    )
    fb_chk = z3.Implies(
        z3.And(exp == u64(DACT_REPROVE), src == u64(DSRC_TEE)),
        z3.And(
            load_le(st.mem, u64(ATT_BASE + 16), 8) == u64(DSRC_ZK),
            load_le(st.mem, u64(ATT_BASE + 40), 8) == u64(0),
            load_le(st.mem, u64(ATT_BASE + 48), 8) == u64(0),
        ),
    )
    return z3.And(st.regs[0] == exp, drop_ph, fb_chk)


register_spec(ProofSpec(
    name="mako_cdrv_apply_chain",
    setup=_att_setup,
    postcond=_post_chain,
))


# 5. mako_cdrv_apply_submit
def _post_submit(s0, st):
    rev, tlim = s0.regs[1], s0.regs[2]
    phase = load_le(s0.mem, u64(ATT_BASE + 8), 8)
    src = load_le(s0.mem, u64(ATT_BASE + 16), 8)
    tcnt = load_le(s0.mem, u64(ATT_BASE + 48), 8)
    flags = load_le(s0.mem, u64(ATT_BASE + 56), 8)
    has_fb = (flags & u64(DA_FLG_HAS_ZK_FALLBACK)) != u64(0)
    fb_act = z3.If(has_fb, u64(DACT_REPROVE), u64(DACT_DROP))
    is_tee = src == u64(DSRC_TEE)
    trans_act = z3.If(
        z3.Not(is_tee),
        u64(DACT_IDLE),
        z3.If(z3.ULE(tcnt + u64(1), tlim), u64(DACT_IDLE), fb_act),
    )
    active_act = z3.If(
        z3.Or(rev == u64(DREV_NONE), rev == u64(DREV_ALREADY_PROVEN)),
        u64(DACT_DROP),
        z3.If(
            z3.Or(rev == u64(DREV_L1_TOO_OLD), rev == u64(DREV_INVALID_PARENT)),
            u64(DACT_IGNORE),
            z3.If(
                rev == u64(DREV_INVALID_PROOF),
                z3.If(is_tee, fb_act, u64(DACT_IGNORE)),
                z3.If(
                    rev == u64(DREV_INVALID_SIGNER),
                    z3.If(is_tee, fb_act, u64(DACT_DROP)),
                    trans_act,
                ),
            ),
        ),
    )
    exp = z3.If(phase == u64(DPH_READY), active_act, u64(DACT_IDLE))
    ign_ph = z3.Implies(
        exp == u64(DACT_IGNORE),
        load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_IGNORED),
    )
    drp_ph = z3.Implies(
        exp == u64(DACT_DROP),
        load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_DROPPED),
    )
    return z3.And(st.regs[0] == exp, ign_ph, drp_ph)


register_spec(ProofSpec(
    name="mako_cdrv_apply_submit",
    setup=_att_setup,
    postcond=_post_submit,
))


# 6. mako_cdrv_apply_reprove_started
def _post_reprove_started(s0, st):
    ok, now, max_r = s0.regs[1], s0.regs[2], s0.regs[3]
    phase = load_le(s0.mem, u64(ATT_BASE + 8), 8)
    pr = load_le(s0.mem, u64(ATT_BASE + 40), 8)
    active = phase == u64(DPH_NEEDS_REPROVE)
    dropped = z3.And(active, ok == u64(0), z3.UGT(pr + u64(1), max_r))
    started = z3.And(active, ok != u64(0))
    return z3.And(
        st.regs[0] == z3.If(dropped, u64(DACT_DROP), u64(DACT_IDLE)),
        z3.Implies(
            started,
            z3.And(
                load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_AWAITING_PROVER),
                load_le(st.mem, u64(ATT_BASE + 32), 8) == now,
            ),
        ),
        z3.Implies(dropped, load_le(st.mem, u64(ATT_BASE + 8), 8) == u64(DPH_DROPPED)),
    )


register_spec(ProofSpec(
    name="mako_cdrv_apply_reprove_started",
    setup=_att_setup,
    postcond=_post_reprove_started,
))


# 7. mako_cdrv_bond_classify
def _post_bond_classify(s0, st):
    gstat, owned, credit = s0.regs[0], s0.regs[1], s0.regs[2]
    unlock_ts, now, delay, can_res = s0.regs[3], s0.regs[4], s0.regs[5], s0.regs[6]
    matured = z3.And(z3.UGE(now, unlock_ts), z3.UGE(now - unlock_ts, delay))
    res_act = z3.If(
        credit == u64(0),
        u64(BCLAIM_NONE),
        z3.If(
            unlock_ts == u64(0),
            u64(BCLAIM_UNLOCK),
            z3.If(matured, u64(BCLAIM_WITHDRAW), u64(BCLAIM_NONE)),
        ),
    )
    exp = z3.If(
        owned == u64(0),
        u64(BCLAIM_NONE),
        z3.If(
            gstat == u64(FDG_IN_PROGRESS),
            z3.If(can_res != u64(0), u64(BCLAIM_RESOLVE), u64(BCLAIM_NONE)),
            res_act,
        ),
    )
    return st.regs[0] == exp


register_spec(ProofSpec(
    name="mako_cdrv_bond_classify",
    postcond=_post_bond_classify,
))


# 8. mako_cdrv_ignored_ring_add
def _setup_ring(st):
    st.regs[0] = u64(RING_BASE)
    st.regs[2] = u64(LEN_BASE)
    st.regs[3] = u64(HEAD_BASE)
    st.regions.append(MemRegion("ring", u64(RING_BASE), u64(64 * 8), True))
    st.regions.append(MemRegion("io_len", u64(LEN_BASE), u64(8), True))
    st.regions.append(MemRegion("io_head", u64(HEAD_BASE), u64(8), True))


def _inv_ring(s0, st):
    cap = s0.regs[1]
    ln = load_le(s0.mem, u64(LEN_BASE), 8)
    hd = load_le(s0.mem, u64(HEAD_BASE), 8)
    return z3.And(
        st.regs[0] == u64(RING_BASE),
        st.regs[1] == cap,
        st.regs[2] == u64(LEN_BASE),
        st.regs[3] == u64(HEAD_BASE),
        st.regs[4] == s0.regs[4],
        st.regs[5] == ln,
        st.regs[6] == hd,
        cap != u64(0),
        z3.ULE(ln, cap),
        z3.ULT(hd, cap),
        z3.ULE(st.regs[7], ln),
    )


def _var_ring(s0, st):
    return z3.If(z3.ULE(st.regs[7], st.regs[5]), st.regs[5] - st.regs[7], u64(0))


def _post_ring(s0, st):
    cap = s0.regs[1]
    ln = load_le(s0.mem, u64(LEN_BASE), 8)
    hd = load_le(s0.mem, u64(HEAD_BASE), 8)
    bad = z3.Or(cap == u64(0), z3.UGT(ln, cap), z3.UGE(hd, cap))
    new_ln = load_le(st.mem, u64(LEN_BASE), 8)
    new_hd = load_le(st.mem, u64(HEAD_BASE), 8)
    ok = z3.And(
        z3.ULE(st.regs[0], u64(2)),
        z3.ULE(new_ln, cap),
        z3.ULT(new_hd, cap),
        z3.Implies(st.regs[0] == u64(1), z3.And(z3.ULT(ln, cap), new_ln == ln + u64(1))),
        z3.Implies(st.regs[0] == u64(2), z3.And(ln == cap, new_ln == cap)),
    )
    return z3.If(bad, st.regs[0] == u64(MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_cdrv_ignored_ring_add",
    setup=_setup_ring,
    precond=lambda e: z3.ULE(e.regs[1], u64(64)),
    loops=(
        LoopInvariant(
            label=".Lcir_scan",
            invariant=_inv_ring,
            variant=_var_ring,
            havoc_regs=(7, 8),
        ),
    ),
    postcond=_post_ring,
))
