/* SP1 PLONK receipt-to-onchain seal encoder, ZK worker lease/heartbeat/job queue state machine,
 * journal digest binding, and EIP-1559 fee-bumping L1 proof transaction submitter.
 * Parity with public base/base crates/proof/{submission,worker}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "proposer_defs.inc"

.text
.p2align 2

/* i64 mako_zk_encode_plonk_seal(u8 *out, u64 out_cap, u64 sp1_variant,
 *                               const u8 vkey_hash[32], const u8 *proof, u64 proof_len,
 *                               u64 has_tee_2fa, u64 *out_written) -> 0 / ERR.
 * Encodes [0x01 (ZK) | vkey_hash[0..3] | proof[0..proof_len-1]].
 * Rejects non-PLONK variant, TEE-2FA receipt, mock (empty) proof, or short output buffer. */
FN_BEGIN mako_zk_encode_plonk_seal
    cmp     x2, #ZKW_SP1_MAX_VARIANT
    b.hi    .Lzep_inv
    cmp     x2, #ZKW_SP1_PLONK_VARIANT
    b.ne    .Lzep_unsup
    cbnz    x6, .Lzep_crypto
    cbz     x5, .Lzep_inv
    cmp     x5, #AV_MAX_ZK_PROOF_LEN
    b.hi    .Lzep_bounds
    add     x8, x5, #5
    cmp     x1, x8
    b.lo    .Lzep_bounds
    mov     w9, #AV_PROOF_TYPE_ZK
    strb    w9, [x0, #0]
    ldr     w10, [x3, #0]
    str     w10, [x0, #1]
    mov     x11, #0
.Lzep_copy:
    cmp     x11, x5
    b.hs    .Lzep_done
    ldrb    w12, [x4, x11]
    add     x13, x11, #5
    strb    w12, [x0, x13]
    add     x11, x11, #1
    b       .Lzep_copy
.Lzep_done:
    str     x8, [x7, #0]
    mov     x0, #MAKO_OK
    ret
.Lzep_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
.Lzep_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lzep_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lzep_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_encode_plonk_seal

/* i64 mako_zk_verify_receipt_journal(const u8 *journal, u64 journal_len,
 *                                    const u8 expected_digest[32]) -> 0 / ERR.
 * Verifies journal_len in [196, 4096] and constant-time keccak256(journal) == expected_digest. */
FN_BEGIN mako_zk_verify_receipt_journal
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    cmp     x1, #TEE_MIN_JOURNAL_LEN
    b.lo    .Lzvr_inv
    cmp     x1, #4096
    b.hi    .Lzvr_inv
    mov     x19, x2
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    ldp     x3, x4, [sp, #32]
    ldp     x5, x6, [sp, #48]
    ldp     x7, x8, [x19, #0]
    ldp     x9, x10, [x19, #16]
    eor     x3, x3, x7
    eor     x4, x4, x8
    eor     x5, x5, x9
    eor     x6, x6, x10
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Lzvr_crypto
    mov     x0, #MAKO_OK
    b       .Lzvr_ret
.Lzvr_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lzvr_ret
.Lzvr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lzvr_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_zk_verify_receipt_journal

/* void mako_zk_worker_lease_params(u64 req_iv_ms, u64 req_lock_s, u64 req_max_fail,
 *                                  u64 *out_iv_ms, u64 *out_lock_s, u64 *out_max_fail).
 * Normalizes WorkerHeartbeatConfig per base-proof-worker heartbeat.rs. */
FN_BEGIN mako_zk_worker_lease_params
    mov     x6, #ZKW_MIN_HB_MS
    cmp     x0, x6
    csel    x0, x6, x0, lo
    mov     x7, #ZKW_DEF_LOCK_SECS
    cmp     x1, #0
    csel    x1, x7, x1, eq
    mov     x8, #1
    cmp     x2, #0
    csel    x2, x8, x2, eq
    str     x0, [x3, #0]
    str     x1, [x4, #0]
    str     x2, [x5, #0]
    ret
FN_END mako_zk_worker_lease_params

/* i64 mako_zk_job_init(MakoZkJob *job, u64 session_id, u64 start_block, u64 target_block,
 *                      u64 max_attempts, u64 proof_type, const u8 journal_hash[32]) -> 0 / ERR. */
FN_BEGIN mako_zk_job_init
    cbz     x1, .Lzji_inv
    cmp     x3, x2
    b.ls    .Lzji_inv
    cbz     x4, .Lzji_inv
    cmp     x4, #ZKW_MAX_ATTEMPTS_CAP
    b.hi    .Lzji_inv
    cmp     x5, #AV_PROOF_TYPE_ZK
    b.hi    .Lzji_inv
    ldp     x8, x9, [x6, #0]
    ldp     x10, x11, [x6, #16]
    stp     x1, x2, [x0, #ZKJ_SESSION_ID]
    stp     x3, xzr, [x0, #ZKJ_TARGET_BLOCK]     /* status = ZKJ_ST_QUEUED (0) */
    stp     xzr, xzr, [x0, #ZKJ_WORKER_ID]
    stp     xzr, xzr, [x0, #ZKJ_LOCK_EXP]
    stp     xzr, x4, [x0, #ZKJ_ATTEMPTS]
    stp     x5, xzr, [x0, #ZKJ_PROOF_TYPE]
    stp     x8, x9, [x0, #ZKJ_JOURNAL_HASH]
    stp     x10, x11, [x0, #ZKJ_JOURNAL_HASH + 16]
    mov     x0, #MAKO_OK
    ret
.Lzji_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_job_init

/* i64 mako_zk_job_claim(MakoZkJob *job, u64 worker_id, u64 lock_id,
 *                       u64 now_s, u64 lock_dur_s) -> 0 / ERR.
 * Claims a QUEUED, TIMED_OUT, or lease-expired RUNNING job when attempts < max_attempts. */
FN_BEGIN mako_zk_job_claim
    cbz     x1, .Lzjc_inv
    cbz     x2, .Lzjc_inv
    cbz     x4, .Lzjc_inv
    adds    x5, x3, x4                  /* new lock_expires_at = now_s + lock_dur_s */
    b.cs    .Lzjc_ovf
    ldp     x6, x7, [x0, #ZKJ_ATTEMPTS] /* x6=attempts, x7=max_attempts */
    cmp     x6, x7
    b.hs    .Lzjc_full
    ldr     x8, [x0, #ZKJ_STATUS]
    cmp     x8, #ZKJ_ST_QUEUED
    b.eq    .Lzjc_take
    cmp     x8, #ZKJ_ST_TIMED_OUT
    b.eq    .Lzjc_take
    cmp     x8, #ZKJ_ST_RUNNING
    b.ne    .Lzjc_inv
    /* RUNNING job: only claimable if current lease expired (now_s >= lock_expires_at). */
    ldr     x9, [x0, #ZKJ_LOCK_EXP]
    cmp     x3, x9
    b.lo    .Lzjc_inv
.Lzjc_take:
    mov     x10, #ZKJ_ST_RUNNING
    str     x10, [x0, #ZKJ_STATUS]
    stp     x1, x2, [x0, #ZKJ_WORKER_ID]
    stp     x5, xzr, [x0, #ZKJ_LOCK_EXP]         /* lock_exp=x5, hb_failures=0 */
    add     x6, x6, #1
    str     x6, [x0, #ZKJ_ATTEMPTS]
    mov     x0, #MAKO_OK
    ret
.Lzjc_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lzjc_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lzjc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_job_claim

/* i64 mako_zk_job_heartbeat(MakoZkJob *job, u64 worker_id, u64 lock_id,
 *                           u64 now_s, u64 lock_dur_s, u64 ok, u64 max_fail) -> 0 / ERR.
 * Extends lease on ok!=0; aborts to TIMED_OUT once consecutive failures reach max_fail. */
FN_BEGIN mako_zk_job_heartbeat
    cbz     x4, .Lzjh_inv
    cbz     x6, .Lzjh_inv
    ldr     x7, [x0, #ZKJ_STATUS]
    cmp     x7, #ZKJ_ST_RUNNING
    b.ne    .Lzjh_inv
    ldp     x8, x9, [x0, #ZKJ_WORKER_ID]
    cmp     x8, x1
    b.ne    .Lzjh_inv
    cmp     x9, x2
    b.ne    .Lzjh_inv
    cbz     x5, .Lzjh_fail
    adds    x10, x3, x4
    b.cs    .Lzjh_ovf
    stp     x10, xzr, [x0, #ZKJ_LOCK_EXP]        /* extend lease, reset hb_failures=0 */
    mov     x0, #MAKO_OK
    ret
.Lzjh_fail:
    ldr     x11, [x0, #ZKJ_HB_FAILURES]
    adds    x11, x11, #1
    b.cs    .Lzjh_ovf
    str     x11, [x0, #ZKJ_HB_FAILURES]
    cmp     x11, x6
    b.lo    .Lzjh_keep
    mov     x12, #ZKJ_ST_TIMED_OUT
    str     x12, [x0, #ZKJ_STATUS]
    stp     xzr, xzr, [x0, #ZKJ_WORKER_ID]
.Lzjh_keep:
    mov     x0, #MAKO_OK
    ret
.Lzjh_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lzjh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_job_heartbeat

/* i64 mako_zk_job_complete(MakoZkJob *job, u64 worker_id, u64 lock_id,
 *                          u64 succeeded, const u8 receipt_digest[32]) -> 0 / ERR.
 * Success requires exact constant-time journal_hash match; failure requeues or marks FAILED. */
FN_BEGIN mako_zk_job_complete
    ldr     x5, [x0, #ZKJ_STATUS]
    cmp     x5, #ZKJ_ST_RUNNING
    b.ne    .Lzjo_inv
    ldp     x6, x7, [x0, #ZKJ_WORKER_ID]
    cmp     x6, x1
    b.ne    .Lzjo_inv
    cmp     x7, x2
    b.ne    .Lzjo_inv
    cbz     x3, .Lzjo_fail
    ldp     x8, x9, [x0, #ZKJ_JOURNAL_HASH]
    ldp     x10, x11, [x0, #ZKJ_JOURNAL_HASH + 16]
    ldp     x12, x13, [x4, #0]
    ldp     x14, x15, [x4, #16]
    eor     x8, x8, x12
    eor     x9, x9, x13
    eor     x10, x10, x14
    eor     x11, x11, x15
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cbnz    x8, .Lzjo_crypto
    mov     x5, #ZKJ_ST_SUCCEEDED
    str     x5, [x0, #ZKJ_STATUS]
    mov     x0, #MAKO_OK
    ret
.Lzjo_fail:
    ldp     x8, x9, [x0, #ZKJ_ATTEMPTS]
    cmp     x8, x9
    mov     x10, #ZKJ_ST_QUEUED
    mov     x11, #ZKJ_ST_FAILED
    csel    x10, x10, x11, lo
    str     x10, [x0, #ZKJ_STATUS]
    stp     xzr, xzr, [x0, #ZKJ_WORKER_ID]
    mov     x0, #MAKO_OK
    ret
.Lzjo_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lzjo_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_job_complete

/* i64 mako_zk_tx_fee_bump(u64 cur_max_fee, u64 cur_prio_fee, u64 bump_pct, u64 fee_cap,
 *                         u64 *out_max_fee, u64 *out_prio_fee) -> 0 / ERR.
 * Overflow-safe EIP-1559 RBF fee bump (bump_pct in [10, 200], strict increase <= fee_cap). */
FN_BEGIN mako_zk_tx_fee_bump
    cbz     x0, .Lzfb_inv
    cmp     x1, x0
    b.hi    .Lzfb_inv
    cmp     x2, #10
    b.lo    .Lzfb_inv
    cmp     x2, #200
    b.hi    .Lzfb_inv
    cmp     x3, x0
    b.lo    .Lzfb_inv
    cmp     x0, x3
    b.hs    .Lzfb_bounds                /* already at fee_cap: cannot strictly bump */
    /* Compute max_delta = max(1, (cur_max_fee * bump_pct) / 100) with overflow guard. */
    umulh   x6, x0, x2
    cbnz    x6, .Lzfb_ovf
    mul     x7, x0, x2
    mov     x8, #100
    udiv    x7, x7, x8
    cmp     x7, #0
    csinc   x7, x7, xzr, ne             /* max(1, delta) */
    adds    x9, x0, x7
    b.cs    .Lzfb_ovf
    cmp     x9, x3
    csel    x9, x3, x9, hi              /* clamp to fee_cap (still > cur_max_fee) */
    /* Compute prio_delta = max(1, (cur_prio_fee * bump_pct) / 100) when cur_prio_fee > 0. */
    umulh   x6, x1, x2
    cbnz    x6, .Lzfb_ovf
    mul     x10, x1, x2
    udiv    x10, x10, x8
    cmp     x10, #0
    csinc   x10, x10, xzr, ne
    adds    x11, x1, x10
    b.cs    .Lzfb_ovf
    cmp     x11, x9
    csel    x11, x9, x11, hi            /* prio_fee <= max_fee invariant */
    str     x9, [x4, #0]
    str     x11, [x5, #0]
    mov     x0, #MAKO_OK
    ret
.Lzfb_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lzfb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lzfb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zk_tx_fee_bump

/* i64 mako_zk_tx_submit_step(MakoZkTxSubmit *sub, u64 now_s, u64 mined_ok, u64 reverted,
 *                            u64 revert_sel_u32, u64 bump_pct, u64 fee_cap) -> action (SUBM_ACT_*).
 * Advances L1 proof tx submission state across confirmation, classified revert, or fee bump. */
FN_BEGIN mako_zk_tx_submit_step
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=new_max_fee, [sp,#56]=new_prio_fee */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x5
    mov     x22, x6
    cbnz    x2, .Lzts_conf
    cbnz    x3, .Lzts_rev
    /* Still pending: check resubmit budget, then fee-bump. */
    ldp     x7, x8, [x19, #ZKT_RESUBMITS]
    cmp     x7, x8
    b.hs    .Lzts_exhaust
    ldp     x0, x1, [x19, #ZKT_MAX_FEE]
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_zk_tx_fee_bump)
    cbnz    x0, .Lzts_exhaust
    ldp     x9, x10, [sp, #48]
    stp     x9, x10, [x19, #ZKT_MAX_FEE]
    str     x20, [x19, #ZKT_SUBMIT_TS]
    ldr     x7, [x19, #ZKT_RESUBMITS]
    add     x7, x7, #1
    str     x7, [x19, #ZKT_RESUBMITS]
    mov     x11, #ZKT_ST_PENDING
    mov     x0, #SUBM_ACT_RETRY
    stp     x11, x0, [x19, #ZKT_STATUS]
    b       .Lzts_ret
.Lzts_conf:
    mov     x11, #ZKT_ST_CONFIRMED
    mov     x0, #SUBM_ACT_ADVANCE
    stp     x11, x0, [x19, #ZKT_STATUS]
    b       .Lzts_ret
.Lzts_rev:
    rev     x4, x4
    lsr     x4, x4, #32
    str     w4, [sp, #48]
    add     x0, sp, #48
    mov     x1, #4
    bl      SYM(mako_subm_classify_revert)
    bl      SYM(mako_subm_revert_action)
    mov     x11, #ZKT_ST_REVERTED
    stp     x11, x0, [x19, #ZKT_STATUS]
    b       .Lzts_ret
.Lzts_exhaust:
    mov     x11, #ZKT_ST_EXHAUSTED
    mov     x0, #SUBM_ACT_ABORT
    stp     x11, x0, [x19, #ZKT_STATUS]
.Lzts_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_zk_tx_submit_step
