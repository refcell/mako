/* Multi-worker TEE+ZK prover pool DST with worker crashes, heartbeat timeout retries,
 * corrupted receipt rejection, EIP-1559 fee-bump replacement, and DelayedWETH bond conservation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "sim_defs.inc"

SECTION_RODATA
.p2align 3
L_zkd_vkey:   .byte 0x5a, 0x09, 0x3a, 0x2f, 0,0,0,0, 0,0,0,0, 0,0,0,0
              .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
L_zkd_proof:  .byte 0xab, 0xcd, 0xef, 0x01

.text
.p2align 2

/* void mako_sim_zk_init(MakoZkPoolState *st, u64 seed). */
FN_BEGIN mako_sim_zk_init
    stp     x1, xzr, [x0, #ZKP_SEED]
    stp     xzr, xzr, [x0, #ZKP_JOBS_OK]
    stp     xzr, xzr, [x0, #ZKP_TIMEOUTS]
    stp     xzr, xzr, [x0, #ZKP_REV_ADV]
    stp     xzr, xzr, [x0, #ZKP_BONDS]
    movz    x2, #0x517c
    movk    x2, #0x9e37, lsl #48
    eor     x2, x2, x1
    stp     x2, xzr, [x0, #ZKP_DIGEST]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_sim_zk_init

/* void mako_sim_zk_mix(MakoZkPoolState *st, u64 v1, u64 v2). */
FN_BEGIN mako_sim_zk_mix
    ldr     x3, [x0, #ZKP_DIGEST]
    eor     x3, x3, x1
    ror     x3, x3, #13
    add     x3, x3, x2
    eor     x3, x3, x3, lsr #7
    str     x3, [x0, #ZKP_DIGEST]
    ret
FN_END mako_sim_zk_mix

/* void mako_sim_zk_fill_journal(u8 good[32], u8 bad[32], u64 seed, u64 session_id). */
FN_BEGIN mako_sim_zk_fill_journal
    eor     x4, x2, x3
    add     x5, x2, x3
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    eor     x6, x2, #1
    stp     x6, x3, [x1, #0]
    stp     x4, x5, [x1, #16]
    ret
FN_END mako_sim_zk_fill_journal

/* i64 mako_sim_zk_hb_reclaim(MakoZkPoolState *st, MakoZkJob *job, u64 now_s) -> 0/ERR.
 * Fails 2 heartbeats -> TIMED_OUT, then worker 2 reclaims and increments ZKP_TIMEOUTS. */
FN_BEGIN mako_sim_zk_hb_reclaim
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    mov     x1, #1
    mov     x2, #10
    add     x3, x21, #30
    mov     x4, #300
    mov     x5, #0
    mov     x6, #2
    bl      SYM(mako_zk_job_heartbeat)
    cbnz    x0, .Lzhr_ret
    mov     x0, x20
    mov     x1, #1
    mov     x2, #10
    add     x3, x21, #60
    mov     x4, #300
    mov     x5, #0
    mov     x6, #2
    bl      SYM(mako_zk_job_heartbeat)
    cbnz    x0, .Lzhr_ret
    mov     x0, x20
    mov     x1, #2
    mov     x2, #20
    add     x3, x21, #65
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cbnz    x0, .Lzhr_ret
    ldr     x8, [x19, #ZKP_TIMEOUTS]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_TIMEOUTS]
    mov     x0, #MAKO_OK
.Lzhr_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_zk_hb_reclaim

/* i64 mako_sim_zk_fault_lease(MakoZkPoolState *st, MakoZkJob *job, u64 roll, u64 now_s,
 *                             u64 *out_wid, u64 *out_lid) -> 0 / ERR.
 * Claims job with worker 1, then injects healthy heartbeat, timeout reclaim, or crash steal. */
FN_BEGIN mako_sim_zk_fault_lease
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* job */
    mov     x21, x2                     /* roll */
    mov     x22, x3                     /* now_s */
    mov     x23, x4                     /* out_wid */
    mov     x24, x5                     /* out_lid */
    mov     x0, x20
    mov     x1, #1
    mov     x2, #10
    mov     x3, x22
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cbnz    x0, .Lzfl_ret
    and     x7, x21, #3
    cbz     x7, .Lzfl_timeout
    cmp     x7, #1
    b.eq    .Lzfl_crash
    mov     x0, x20
    mov     x1, #1
    mov     x2, #10
    add     x3, x22, #60
    mov     x4, #300
    mov     x5, #1
    mov     x6, #2
    bl      SYM(mako_zk_job_heartbeat)
    cbnz    x0, .Lzfl_ret
    mov     x1, #1
    mov     x2, #10
    b       .Lzfl_ok
.Lzfl_timeout:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_sim_zk_hb_reclaim)
    cbnz    x0, .Lzfl_ret
    mov     x1, #2
    mov     x2, #20
    b       .Lzfl_ok
.Lzfl_crash:
    mov     x0, x20
    mov     x1, #2
    mov     x2, #21
    add     x3, x22, #100
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lzfl_bad
    mov     x0, x20
    mov     x1, #2
    mov     x2, #21
    add     x3, x22, #300
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cbnz    x0, .Lzfl_ret
    ldr     x8, [x19, #ZKP_CRASHES]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_CRASHES]
    mov     x1, #2
    mov     x2, #21
.Lzfl_ok:
    str     x1, [x23, #0]
    str     x2, [x24, #0]
    mov     x0, #MAKO_OK
    b       .Lzfl_ret
.Lzfl_bad:
    ldr     x8, [x19, #ZKP_BAD_ACC]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_BAD_ACC]
    mov     x0, #MAKO_ERR_CRYPTO
.Lzfl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_zk_fault_lease

/* i64 mako_sim_zk_exec_worker_pool(MakoZkPoolState *st, MakoZkJob *job, u64 roll,
 *                                  u64 now_s, const u8 good[32], const u8 bad[32]) -> 0/ERR.
 * Drives lease faults, corrupted receipt rejection, job completion, and PLONK seal encoding. */
FN_BEGIN mako_sim_zk_exec_worker_pool
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..111]=seal_buf(32B), [sp,#112]=seal_len, [sp,#120]=cur_wid, [sp,#128]=cur_lid */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* job */
    mov     x21, x2                     /* roll */
    mov     x23, x4                     /* good */
    mov     x24, x5                     /* bad */
    add     x4, sp, #120
    add     x5, sp, #128
    bl      SYM(mako_sim_zk_fault_lease)
    cbnz    x0, .Lzew_ret
    ldp     x25, x26, [sp, #120]
    and     x7, x21, #7
    cmp     x7, #2
    b.ne    .Lzew_good_done
    mov     x0, x20
    mov     x1, x25
    mov     x2, x26
    mov     x3, #1
    mov     x4, x24
    bl      SYM(mako_zk_job_complete)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lzew_bad
    ldr     x8, [x19, #ZKP_BAD_RCPT]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_BAD_RCPT]
.Lzew_good_done:
    mov     x0, x20
    mov     x1, x25
    mov     x2, x26
    mov     x3, #1
    mov     x4, x23
    bl      SYM(mako_zk_job_complete)
    cbnz    x0, .Lzew_ret
    add     x0, sp, #80
    mov     x1, #32
    mov     x2, #ZKW_SP1_PLONK_VARIANT
    ADR_PAGE(x3, L_zkd_vkey)
    ADD_PAGEOFF(x3, L_zkd_vkey)
    ADR_PAGE(x4, L_zkd_proof)
    ADD_PAGEOFF(x4, L_zkd_proof)
    mov     x5, #4
    mov     x6, #0
    add     x7, sp, #112
    bl      SYM(mako_zk_encode_plonk_seal)
    b       .Lzew_ret
.Lzew_bad:
    ldr     x8, [x19, #ZKP_BAD_ACC]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_BAD_ACC]
    mov     x0, #MAKO_ERR_CRYPTO
.Lzew_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_sim_zk_exec_worker_pool

/* i64 mako_sim_zk_submit_l1(MakoZkPoolState *st, MakoZkTxSubmit *sub,
 *                           u64 roll, u64 now_s) -> 0 / ERR.
 * Exercises EIP-1559 RBF fee bumps + confirmation or AlreadyProven revert recovery. */
FN_BEGIN mako_sim_zk_submit_l1
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* sub */
    mov     x21, x2                     /* roll */
    mov     x22, x3                     /* now_s */
    /* Init MakoZkTxSubmit: max_fee=1000, prio_fee=100, max_resubmits=4. */
    stp     xzr, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
    stp     xzr, xzr, [x20, #32]
    stp     xzr, xzr, [x20, #48]
    mov     x4, #1000
    mov     x5, #100
    stp     x4, x5, [x20, #ZKT_MAX_FEE]
    mov     x4, #4
    str     x4, [x20, #ZKT_MAX_RESUBMITS]
    /* Inject 1 fee bump on (roll & 4) != 0, 2 fee bumps on (roll & 12) == 12. */
    tst     x21, #4
    b.eq    .Lzsl_final
    mov     x0, x20
    add     x1, x22, #12
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #25
    mov     x6, #50000
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_RETRY
    b.ne    .Lzsl_err
    ldr     x8, [x19, #ZKP_FEE_BUMPS]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_FEE_BUMPS]
    tst     x21, #8
    b.eq    .Lzsl_final
    mov     x0, x20
    add     x1, x22, #24
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #25
    mov     x6, #50000
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_RETRY
    b.ne    .Lzsl_err
    ldr     x8, [x19, #ZKP_FEE_BUMPS]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_FEE_BUMPS]
.Lzsl_final:
    /* On (roll & 16) != 0: AlreadyProven revert -> SUBM_ACT_ADVANCE; else mined_ok=1. */
    tst     x21, #16
    b.ne    .Lzsl_rev
    mov     x0, x20
    add     x1, x22, #36
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    mov     x5, #25
    mov     x6, #50000
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Lzsl_err
    mov     x0, #MAKO_OK
    b       .Lzsl_ret
.Lzsl_rev:
    mov     x0, x20
    add     x1, x22, #36
    mov     x2, #0
    mov     x3, #1
    movz    x4, #0x297a
    movk    x4, #0x7141, lsl #16        /* AlreadyProven() */
    mov     x5, #25
    mov     x6, #50000
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Lzsl_err
    ldr     x8, [x19, #ZKP_REV_ADV]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_REV_ADV]
    mov     x0, #MAKO_OK
    b       .Lzsl_ret
.Lzsl_err:
    mov     x0, #MAKO_ERR_INVALID
.Lzsl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_zk_submit_l1

/* i64 mako_sim_zk_settle_bond(MakoZkPoolState *st, u64 bond_wei) -> 0 / ERR.
 * Deposits, settles, and audits 100% ETH conservation via mako_fdg_bond_*. */
FN_BEGIN mako_sim_zk_settle_bond
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..71]=MakoBondLedger(40B), [80..111]=MakoBondEntry(32B), [112]=rec, [120]=amt */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #1
    bl      SYM(mako_fdg_bond_init)
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, x20
    bl      SYM(mako_fdg_bond_deposit)
    tbnz    x0, #63, .Lzsb_ret
    mov     x1, x0
    add     x0, sp, #32
    add     x2, sp, #112
    add     x3, sp, #120
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lzsb_ret
    add     x0, sp, #32
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Lzsb_ret
    ldr     x8, [x19, #ZKP_BONDS]
    add     x8, x8, #1
    str     x8, [x19, #ZKP_BONDS]
    mov     x0, #MAKO_OK
.Lzsb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_sim_zk_settle_bond

/* i64 mako_sim_zk_step_job(MakoZkPoolState *st, MakoPrng *rng, u64 idx) -> 0 / ERR. */
FN_BEGIN mako_sim_zk_step_job
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=good(32B), [80..111]=bad(32B), [112..239]=job(128B), [240..303]=sub(64B) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* rng */
    mov     x21, x2                     /* idx */
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x22, x0                     /* roll */
    add     x0, sp, #48
    add     x1, sp, #80
    ldr     x2, [x19, #ZKP_SEED]
    add     x3, x21, #1
    bl      SYM(mako_sim_zk_fill_journal)
    add     x0, sp, #112
    add     x1, x21, #1                 /* session_id = idx + 1 */
    lsl     x2, x21, #4                 /* start_block = idx * 16 */
    add     x3, x2, #16                 /* target_block = start + 16 */
    mov     x4, #4                      /* max_attempts = 4 */
    mov     x5, #AV_PROOF_TYPE_ZK
    add     x6, sp, #48
    bl      SYM(mako_zk_job_init)
    cbnz    x0, .Lzsj_ret
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, x22
    mov     x3, #1000
    add     x3, x3, x21, lsl #6
    add     x4, sp, #48
    add     x5, sp, #80
    bl      SYM(mako_sim_zk_exec_worker_pool)
    cbnz    x0, .Lzsj_ret
    mov     x0, x19
    add     x1, sp, #240
    mov     x2, x22
    mov     x3, #2000
    add     x3, x3, x21, lsl #6
    bl      SYM(mako_sim_zk_submit_l1)
    cbnz    x0, .Lzsj_ret
    mov     x0, x19
    mov     x1, #1000
    bl      SYM(mako_sim_zk_settle_bond)
    cbnz    x0, .Lzsj_ret
    ldp     x4, x5, [x19, #ZKP_JOBS_RUN]
    add     x4, x4, #1
    add     x5, x5, #1
    stp     x4, x5, [x19, #ZKP_JOBS_RUN]
    mov     x0, x19
    mov     x1, x22
    ldr     x2, [sp, #240 + ZKT_MAX_FEE]
    bl      SYM(mako_sim_zk_mix)
    mov     x0, #MAKO_OK
.Lzsj_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_sim_zk_step_job

/* i64 mako_sim_zkworker_run(u64 seed, u64 jobs, MakoZkPoolState *out_st) -> 0 / ERR. */
FN_BEGIN mako_sim_zkworker_run
    cbz     x1, .Lzwr_inv
    cmp     x1, #64
    b.hi    .Lzwr_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = MakoPrng (32B) */
    mov     x19, x0                     /* seed */
    mov     x20, x1                     /* jobs */
    mov     x21, x2                     /* out_st */
    mov     x22, #0                     /* idx */
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_sim_zk_init)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_prng_seed)
.Lzwr_loop:
    cmp     x22, x20
    b.hs    .Lzwr_check
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_sim_zk_step_job)
    cbnz    x0, .Lzwr_ret
    add     x22, x22, #1
    b       .Lzwr_loop
.Lzwr_check:
    ldr     x3, [x21, #ZKP_BAD_ACC]
    cbnz    x3, .Lzwr_bad
    mov     x0, #MAKO_OK
    b       .Lzwr_ret
.Lzwr_bad:
    mov     x0, #MAKO_ERR_CRYPTO
.Lzwr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lzwr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_zkworker_run

/* i64 mako_sim_zkworker_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_zkworker_swarm
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..175] = MakoZkPoolState (128B) */
    mov     x19, x0                     /* cur_seed */
    mov     x3, #1024
    cmp     x1, x3
    csel    x20, x1, x3, ls             /* rem */
    mov     x21, x2                     /* out_xor */
    mov     x22, #0                     /* acc */
.Lzws_loop:
    cbz     x20, .Lzws_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #16
    add     x2, sp, #48
    bl      SYM(mako_sim_zkworker_run)
    cbnz    x0, .Lzws_ret
    ldr     x1, [sp, #48 + ZKP_DIGEST]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lzws_loop
.Lzws_ok:
    str     x22, [x21, #0]
    mov     x0, #MAKO_OK
.Lzws_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_sim_zkworker_swarm
