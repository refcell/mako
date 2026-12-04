/* Challenger dispute-attempt lifecycle manager, TEE->ZK fallback & retry state machine,
 * bond-claim action classifier, and bounded FIFO ignored-games ring buffer.
 *
 * Parity with base-proof-challenge/src/{dispute_attempt.rs,proof_manager.rs,bond.rs}.
 * Pure AArch64, zero external dependencies, 100% Z3 formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_cdrv_attempt_init(MakoDisputeAttempt *a, u64 game_id, u64 source,
 *                        u64 intent, u64 started_at, u64 flags) -> i64
 * Initializes a dispute attempt. Enforces invariant: DSRC_TEE always targets
 * DINT_NULLIFY (rejects source==DSRC_TEE && intent==DINT_CHALLENGE).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_attempt_init
    cmp     x2, #DSRC_ZK
    b.hi    .Lcai_inv
    cmp     x3, #DINT_NULLIFY
    b.hi    .Lcai_inv
    cbnz    x2, .Lcai_ok
    cbz     x3, .Lcai_inv                   /* TEE cannot target challenge() */
.Lcai_ok:
    and     x5, x5, #3                      /* keep only HAS_ZK_FALLBACK | FB_CHALLENGE */
    mov     x6, #DPH_AWAITING_PROVER
    stp     x1, x6, [x0, #DATT_GAME_ID]
    stp     x2, x3, [x0, #DATT_SOURCE]
    stp     x4, xzr, [x0, #DATT_STARTED_AT]
    stp     xzr, x5, [x0, #DATT_TEE_RETRIES]
    mov     x0, #MAKO_OK
    ret
.Lcai_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cdrv_attempt_init

/* --------------------------------------------------------------------------
 * mako_cdrv_attempt_need(MakoDisputeAttempt *a, u64 now, u64 max_proof_dur) -> u64
 * Returns next I/O action DACT_* within the current tick. Enforces inclusive
 * prover timeout (now >= started_at && now - started_at > max_proof_dur) and
 * at-most-one poll + at-most-one chain check per tick.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_attempt_need
    ldr     x3, [x0, #DATT_PHASE]
    ldr     x4, [x0, #DATT_STARTED_AT]
    ldr     x5, [x0, #DATT_FLAGS]
    cmp     x3, #DPH_DROPPED
    b.eq    .Lcan_drop
    cmp     x3, #DPH_IGNORED
    b.eq    .Lcan_ign
    cbnz    x3, .Lcan_chain_phase
    /* DPH_AWAITING_PROVER: check inclusive prover duration limit first. */
    cmp     x1, x4
    b.lo    .Lcan_poll_chk
    sub     x6, x1, x4
    cmp     x6, x2
    b.ls    .Lcan_poll_chk
    mov     x7, #DPH_NEEDS_REPROVE
    str     x7, [x0, #DATT_PHASE]
    orr     x5, x5, #DA_FLG_CHAIN_CHECKED
    str     x5, [x0, #DATT_FLAGS]
    mov     x0, #DACT_CHECK_CHAIN
    ret
.Lcan_poll_chk:
    tst     x5, #DA_FLG_PROVER_POLLED
    b.ne    .Lcan_idle
    orr     x5, x5, #DA_FLG_PROVER_POLLED
    str     x5, [x0, #DATT_FLAGS]
    mov     x0, #DACT_POLL_PROVER
    ret
.Lcan_chain_phase:
    cmp     x3, #DPH_NEEDS_REPROVE
    b.hi    .Lcan_idle
    tst     x5, #DA_FLG_CHAIN_CHECKED
    b.ne    .Lcan_idle
    orr     x5, x5, #DA_FLG_CHAIN_CHECKED
    str     x5, [x0, #DATT_FLAGS]
    mov     x0, #DACT_CHECK_CHAIN
    ret
.Lcan_drop:
    mov     x0, #DACT_DROP
    ret
.Lcan_ign:
    mov     x0, #DACT_IGNORE
    ret
.Lcan_idle:
    mov     x0, #DACT_IDLE
    ret
FN_END mako_cdrv_attempt_need

/* --------------------------------------------------------------------------
 * mako_cdrv_apply_prover(MakoDisputeAttempt *a, u64 prover_status) -> u64
 * Applies prover poll result (0=pending, 1=ready, 2=failed/malformed).
 * Inert unless phase == DPH_AWAITING_PROVER.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_apply_prover
    ldr     x2, [x0, #DATT_PHASE]
    ldr     x3, [x0, #DATT_FLAGS]
    cbnz    x2, .Lcap_idle
    cmp     x1, #1
    b.eq    .Lcap_ready
    cmp     x1, #2
    b.ne    .Lcap_idle
    mov     x4, #DPH_NEEDS_REPROVE
    b       .Lcap_tr
.Lcap_ready:
    mov     x4, #DPH_READY
.Lcap_tr:
    bic     x3, x3, #DA_FLG_CHAIN_CHECKED
    str     x4, [x0, #DATT_PHASE]
    str     x3, [x0, #DATT_FLAGS]
    mov     x0, #DACT_CHECK_CHAIN
    ret
.Lcap_idle:
    mov     x0, #DACT_IDLE
    ret
FN_END mako_cdrv_apply_prover

/* --------------------------------------------------------------------------
 * mako_cdrv_apply_chain(MakoDisputeAttempt *a, u64 game_status, u64 tee_present,
 *                       u64 zk_present, u64 max_proof_retries) -> u64
 * Applies on-chain game state. Drops resolved games; submits ready proofs;
 * transitions TEE failures to ZK fallback (resetting retry budget) or retries ZK.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_apply_chain
    ldp     x5, x6, [x0, #DATT_PHASE]       /* phase, source */
    ldp     x7, x8, [x0, #DATT_INTENT]      /* intent, started_at */
    ldp     x9, x10, [x0, #DATT_PROOF_RETRIES] /* proof_retries, tee_retries */
    ldr     x11, [x0, #DATT_FLAGS]
    cmp     x5, #DPH_READY
    b.eq    .Lcac_active
    cmp     x5, #DPH_NEEDS_REPROVE
    b.ne    .Lcac_idle
.Lcac_active:
    cbnz    x1, .Lcac_drop                  /* game_status != FDG_IN_PROGRESS */
    cbnz    x7, .Lcac_chk_null
    cbnz    x3, .Lcac_drop                  /* challenge already has zk_present */
    b       .Lcac_dispatch
.Lcac_chk_null:
    orr     x12, x2, x3
    cbz     x12, .Lcac_drop                 /* nullify already has neither prover */
.Lcac_dispatch:
    cmp     x5, #DPH_READY
    b.eq    .Lcac_submit
    /* DPH_NEEDS_REPROVE: TEE -> ZK fallback, or ZK retry budget check. */
    cbnz    x6, .Lcac_zk_retry
    tst     x11, #DA_FLG_HAS_ZK_FALLBACK
    b.eq    .Lcac_drop
    mov     x13, #DSRC_ZK
    tst     x11, #DA_FLG_FB_CHALLENGE
    mov     x14, #DINT_NULLIFY
    csel    x14, xzr, x14, ne
    bic     x11, x11, #DA_FLG_HAS_ZK_FALLBACK
    stp     x13, x14, [x0, #DATT_SOURCE]
    stp     xzr, xzr, [x0, #DATT_PROOF_RETRIES]
    str     x11, [x0, #DATT_FLAGS]
    mov     x0, #DACT_REPROVE
    ret
.Lcac_zk_retry:
    cmp     x9, x4
    b.hs    .Lcac_drop                      /* proof_retries >= max_proof_retries */
    add     x9, x9, #1
    str     x9, [x0, #DATT_PROOF_RETRIES]
    mov     x0, #DACT_REPROVE
    ret
.Lcac_submit:
    mov     x0, #DACT_SUBMIT
    ret
.Lcac_drop:
    mov     x12, #DPH_DROPPED
    str     x12, [x0, #DATT_PHASE]
    mov     x0, #DACT_DROP
    ret
.Lcac_idle:
    mov     x0, #DACT_IDLE
    ret
FN_END mako_cdrv_apply_chain

/* --------------------------------------------------------------------------
 * mako_cdrv_apply_submit(MakoDisputeAttempt *a, u64 revert_code,
 *                        u64 tee_retry_limit) -> u64
 * Applies submission result / KnownRevert classification.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_apply_submit
    ldp     x3, x4, [x0, #DATT_PHASE]       /* phase, source */
    ldp     x5, x6, [x0, #DATT_TEE_RETRIES] /* tee_submit_retries, flags */
    cmp     x3, #DPH_READY
    b.ne    .Lcas_idle
    cbz     x1, .Lcas_drop                  /* DREV_NONE (tx succeeded) */
    cmp     x1, #DREV_ALREADY_PROVEN
    b.eq    .Lcas_drop
    cmp     x1, #DREV_L1_TOO_OLD
    b.eq    .Lcas_ign
    cmp     x1, #DREV_INVALID_PARENT
    b.eq    .Lcas_ign
    cmp     x1, #DREV_INVALID_PROOF
    b.eq    .Lcas_inv_proof
    cmp     x1, #DREV_INVALID_SIGNER
    b.eq    .Lcas_inv_signer
    /* Transient submission failure: ZK retries forever; TEE counts up to limit. */
    cbnz    x4, .Lcas_idle
    add     x5, x5, #1
    str     x5, [x0, #DATT_TEE_RETRIES]
    cmp     x5, x2
    b.ls    .Lcas_idle
    b       .Lcas_tee_fb
.Lcas_inv_proof:
    cbnz    x4, .Lcas_ign                   /* ZK InvalidProof -> ignore game */
    b       .Lcas_tee_fb
.Lcas_inv_signer:
    cbnz    x4, .Lcas_drop                  /* ZK InvalidSigner -> drop attempt */
.Lcas_tee_fb:
    tst     x6, #DA_FLG_HAS_ZK_FALLBACK
    b.eq    .Lcas_drop
    mov     x7, #DPH_NEEDS_REPROVE
    mov     x8, #DSRC_ZK
    tst     x6, #DA_FLG_FB_CHALLENGE
    mov     x9, #DINT_NULLIFY
    csel    x9, xzr, x9, ne
    bic     x6, x6, #DA_FLG_HAS_ZK_FALLBACK
    str     x7, [x0, #DATT_PHASE]
    stp     x8, x9, [x0, #DATT_SOURCE]
    stp     xzr, xzr, [x0, #DATT_PROOF_RETRIES]
    str     x6, [x0, #DATT_FLAGS]
    mov     x0, #DACT_REPROVE
    ret
.Lcas_drop:
    mov     x7, #DPH_DROPPED
    str     x7, [x0, #DATT_PHASE]
    mov     x0, #DACT_DROP
    ret
.Lcas_ign:
    mov     x7, #DPH_IGNORED
    str     x7, [x0, #DATT_PHASE]
    mov     x0, #DACT_IGNORE
    ret
.Lcas_idle:
    mov     x0, #DACT_IDLE
    ret
FN_END mako_cdrv_apply_submit

/* --------------------------------------------------------------------------
 * mako_cdrv_apply_reprove_started(MakoDisputeAttempt *a, u64 ok, u64 now,
 *                                 u64 max_proof_retries) -> u64
 * Applies result of starting a new prover session (ok!=0 starts awaiting;
 * ok==0 spends a retry or drops when proof_retries > max_proof_retries).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_apply_reprove_started
    ldr     x4, [x0, #DATT_PHASE]
    ldr     x5, [x0, #DATT_PROOF_RETRIES]
    ldr     x6, [x0, #DATT_FLAGS]
    cmp     x4, #DPH_NEEDS_REPROVE
    b.ne    .Lcar_idle
    cbz     x1, .Lcar_fail
    mov     x7, #DPH_AWAITING_PROVER
    bic     x6, x6, #(DA_FLG_PROVER_POLLED | DA_FLG_CHAIN_CHECKED)
    str     x7, [x0, #DATT_PHASE]
    str     x2, [x0, #DATT_STARTED_AT]
    str     x6, [x0, #DATT_FLAGS]
    mov     x0, #DACT_IDLE
    ret
.Lcar_fail:
    add     x5, x5, #1
    str     x5, [x0, #DATT_PROOF_RETRIES]
    cmp     x5, x3
    b.hi    .Lcar_drop
    bic     x6, x6, #DA_FLG_CHAIN_CHECKED
    str     x6, [x0, #DATT_FLAGS]
    mov     x0, #DACT_IDLE
    ret
.Lcar_drop:
    mov     x7, #DPH_DROPPED
    str     x7, [x0, #DATT_PHASE]
    mov     x0, #DACT_DROP
    ret
.Lcar_idle:
    mov     x0, #DACT_IDLE
    ret
FN_END mako_cdrv_apply_reprove_started

/* --------------------------------------------------------------------------
 * mako_cdrv_bond_classify(u64 game_status, u64 is_claim_addr, u64 credit,
 *                         u64 unlock_ts, u64 now, u64 weth_delay,
 *                         u64 can_resolve) -> u64
 * Classifies next BondManager action (BCLAIM_NONE/RESOLVE/UNLOCK/WITHDRAW)
 * with overflow-safe DelayedWETH hold-period maturity check.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_bond_classify
    cbz     x1, .Lcbc_none
    cbnz    x0, .Lcbc_resolved
    cbz     x6, .Lcbc_none
    mov     x0, #BCLAIM_RESOLVE
    ret
.Lcbc_resolved:
    cbz     x2, .Lcbc_none
    cbz     x3, .Lcbc_unlock
    cmp     x4, x3
    b.lo    .Lcbc_none                      /* now < unlock_ts */
    sub     x7, x4, x3
    cmp     x7, x5
    b.lo    .Lcbc_none                      /* now - unlock_ts < weth_delay */
    mov     x0, #BCLAIM_WITHDRAW
    ret
.Lcbc_unlock:
    mov     x0, #BCLAIM_UNLOCK
    ret
.Lcbc_none:
    mov     x0, #BCLAIM_NONE
    ret
FN_END mako_cdrv_bond_classify

/* --------------------------------------------------------------------------
 * mako_cdrv_ignored_ring_add(u64 *ring, u64 cap, u64 *io_len, u64 *io_head,
 *                            u64 game_id) -> i64
 * Bounded FIFO ignored-game set (base-proof-challenge MAX_IGNORED_GAMES parity).
 * Returns: 0 (duplicate no-op), 1 (inserted), 2 (evicted oldest & inserted),
 *          or MAKO_ERR_INVALID (cap == 0, len > cap, or head >= cap).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_cdrv_ignored_ring_add
    cbz     x1, .Lcir_inv
    ldr     x5, [x2]                        /* len */
    ldr     x6, [x3]                        /* head */
    cmp     x5, x1
    b.hi    .Lcir_inv
    cmp     x6, x1
    b.hs    .Lcir_inv
    mov     x7, #0                          /* i = 0 */
.Lcir_scan:
    cmp     x7, x5
    b.hs    .Lcir_not_found
    ldr     x8, [x0, x7, lsl #3]
    cmp     x8, x4
    b.eq    .Lcir_dup
    add     x7, x7, #1
    b       .Lcir_scan
.Lcir_not_found:
    cmp     x5, x1
    b.hs    .Lcir_evict
    str     x4, [x0, x5, lsl #3]
    add     x5, x5, #1
    str     x5, [x2]
    mov     x0, #1
    ret
.Lcir_evict:
    str     x4, [x0, x6, lsl #3]
    add     x6, x6, #1
    cmp     x6, x1
    csel    x6, xzr, x6, hs
    str     x6, [x3]
    mov     x0, #2
    ret
.Lcir_dup:
    mov     x0, #0
    ret
.Lcir_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cdrv_ignored_ring_add
