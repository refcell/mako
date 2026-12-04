/* Tests for src/proof/proposer/zk_worker.S (SP1 PLONK seal golden vector, receipt journal
 * binding, worker lease normalization, claim/heartbeat/lease-steal/complete lifecycle,
 * overflow-safe EIP-1559 fee bump, and L1 tx submitter state transitions). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "proposer_defs.inc"

SECTION_RODATA
.p2align 3
L_zw_vkey:    .byte 0x5a, 0x09, 0x3a, 0x2f, 0,0,0,0, 0,0,0,0, 0,0,0,0
              .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
L_zw_proof:   .byte 0xab, 0xcd
L_zw_exp:     .byte 0x01, 0x5a, 0x09, 0x3a, 0x2f, 0xab, 0xcd

.text
.p2align 2

FN_BEGIN mako_test_proposer_zk_worker
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..63]=seal_out, [64]=written, [72]=iv, [80]=lock_s, [88]=max_f,
     * [96..127]=jhash, [128..159]=bad_hash, [160..287]=job(128B),
     * [288..351]=txsub(64B), [352..575]=journal(224B) */

    /* 1. SP1 PLONK golden vector: [0x01, 0x5a, 0x09, 0x3a, 0x2f, 0xab, 0xcd]. */
    add     x0, sp, #32
    mov     x1, #32
    mov     x2, #ZKW_SP1_PLONK_VARIANT
    ADR_PAGE(x3, L_zw_vkey)
    ADD_PAGEOFF(x3, L_zw_vkey)
    ADR_PAGE(x4, L_zw_proof)
    ADD_PAGEOFF(x4, L_zw_proof)
    mov     x5, #2
    mov     x6, #0
    add     x7, sp, #64
    bl      SYM(mako_zk_encode_plonk_seal)
    cbnz    x0, .Ltzw_fail
    ldr     x1, [sp, #64]
    cmp     x1, #7
    b.ne    .Ltzw_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_zw_exp)
    ADD_PAGEOFF(x1, L_zw_exp)
    mov     x2, #7
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltzw_fail

    /* 2. Reject Groth16 (non-PLONK), TEE-2FA, and mock (empty) proof. */
    add     x0, sp, #32
    mov     x1, #32
    mov     x2, #3                      /* Groth16 */
    ADR_PAGE(x3, L_zw_vkey)
    ADD_PAGEOFF(x3, L_zw_vkey)
    ADR_PAGE(x4, L_zw_proof)
    ADD_PAGEOFF(x4, L_zw_proof)
    mov     x5, #2
    mov     x6, #0
    add     x7, sp, #64
    bl      SYM(mako_zk_encode_plonk_seal)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Ltzw_fail

    add     x0, sp, #32
    mov     x1, #32
    mov     x2, #2
    ADR_PAGE(x3, L_zw_vkey)
    ADD_PAGEOFF(x3, L_zw_vkey)
    ADR_PAGE(x4, L_zw_proof)
    ADD_PAGEOFF(x4, L_zw_proof)
    mov     x5, #2
    mov     x6, #1                      /* has_tee_2fa */
    add     x7, sp, #64
    bl      SYM(mako_zk_encode_plonk_seal)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltzw_fail

    add     x0, sp, #32
    mov     x1, #32
    mov     x2, #2
    ADR_PAGE(x3, L_zw_vkey)
    ADD_PAGEOFF(x3, L_zw_vkey)
    ADR_PAGE(x4, L_zw_proof)
    ADD_PAGEOFF(x4, L_zw_proof)
    mov     x5, #0                      /* mock proof */
    mov     x6, #0
    add     x7, sp, #64
    bl      SYM(mako_zk_encode_plonk_seal)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltzw_fail

    /* 3. Journal receipt commitment verification. */
    add     x0, sp, #352
    mov     x1, #224
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x77
    strb    w1, [sp, #352]
    add     x0, sp, #96
    add     x1, sp, #352
    mov     x2, #224
    bl      SYM(mako_keccak256)
    add     x0, sp, #352
    mov     x1, #224
    add     x2, sp, #96
    bl      SYM(mako_zk_verify_receipt_journal)
    cbnz    x0, .Ltzw_fail

    /* 4. Worker lease normalization (zeros clamp to defaults 1ms, 300s, 1 fail). */
    mov     x0, #0
    mov     x1, #0
    mov     x2, #0
    add     x3, sp, #72
    add     x4, sp, #80
    add     x5, sp, #88
    bl      SYM(mako_zk_worker_lease_params)
    ldr     x1, [sp, #72]
    cmp     x1, #1
    b.ne    .Ltzw_fail
    ldr     x1, [sp, #80]
    cmp     x1, #300
    b.ne    .Ltzw_fail
    ldr     x1, [sp, #88]
    cmp     x1, #1
    b.ne    .Ltzw_fail

    /* 5. Job lifecycle: init -> claim -> heartbeat fail x2 -> TIMED_OUT -> reclaim -> succeed. */
    add     x0, sp, #160
    mov     x1, #42                     /* session_id */
    mov     x2, #100
    mov     x3, #200
    mov     x4, #3                      /* max_attempts */
    mov     x5, #AV_PROOF_TYPE_ZK
    add     x6, sp, #96
    bl      SYM(mako_zk_job_init)
    cbnz    x0, .Ltzw_fail

    add     x0, sp, #160
    mov     x1, #1                      /* worker 1 */
    mov     x2, #10                     /* lock 10 */
    mov     x3, #1000                   /* now */
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cbnz    x0, .Ltzw_fail

    /* Active lease blocks steal before expiry (now=1200 < 1300). */
    add     x0, sp, #160
    mov     x1, #2
    mov     x2, #20
    mov     x3, #1200
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltzw_fail

    /* Two consecutive heartbeat failures with max_fail=2 abort to TIMED_OUT. */
    add     x0, sp, #160
    mov     x1, #1
    mov     x2, #10
    mov     x3, #1030
    mov     x4, #300
    mov     x5, #0
    mov     x6, #2
    bl      SYM(mako_zk_job_heartbeat)
    cbnz    x0, .Ltzw_fail
    add     x0, sp, #160
    mov     x1, #1
    mov     x2, #10
    mov     x3, #1060
    mov     x4, #300
    mov     x5, #0
    mov     x6, #2
    bl      SYM(mako_zk_job_heartbeat)
    cbnz    x0, .Ltzw_fail
    ldr     x1, [sp, #160 + ZKJ_STATUS]
    cmp     x1, #ZKJ_ST_TIMED_OUT
    b.ne    .Ltzw_fail

    /* Worker 2 reclaims TIMED_OUT job; mismatched receipt rejected; real digest succeeds. */
    add     x0, sp, #160
    mov     x1, #2
    mov     x2, #21
    mov     x3, #1065
    mov     x4, #300
    bl      SYM(mako_zk_job_claim)
    cbnz    x0, .Ltzw_fail
    add     x0, sp, #128
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #160
    mov     x1, #2
    mov     x2, #21
    mov     x3, #1
    add     x4, sp, #128
    bl      SYM(mako_zk_job_complete)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltzw_fail
    add     x0, sp, #160
    mov     x1, #2
    mov     x2, #21
    mov     x3, #1
    add     x4, sp, #96
    bl      SYM(mako_zk_job_complete)
    cbnz    x0, .Ltzw_fail
    ldr     x1, [sp, #160 + ZKJ_STATUS]
    cmp     x1, #ZKJ_ST_SUCCEEDED
    b.ne    .Ltzw_fail

    /* 6. EIP-1559 fee bump + L1 submitter step (bump -> revert classify -> confirm). */
    add     x0, sp, #288
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     x1, #1000
    mov     x2, #100
    stp     x1, x2, [sp, #288 + ZKT_MAX_FEE]
    mov     x1, #2
    str     x1, [sp, #288 + ZKT_MAX_RESUBMITS]
    add     x0, sp, #288
    mov     x1, #5000
    mov     x2, #0                      /* pending */
    mov     x3, #0
    mov     x4, #0
    mov     x5, #25                     /* +25% */
    mov     x6, #5000                   /* fee_cap */
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_RETRY
    b.ne    .Ltzw_fail
    ldr     x1, [sp, #288 + ZKT_MAX_FEE]
    cmp     x1, #1250
    b.ne    .Ltzw_fail
    ldr     x1, [sp, #288 + ZKT_PRIO_FEE]
    cmp     x1, #125
    b.ne    .Ltzw_fail

    /* AlreadyProven (0x7141297a) classified as SUBM_ACT_ADVANCE. */
    add     x0, sp, #288
    mov     x1, #5012
    mov     x2, #0
    mov     x3, #1
    movz    x4, #0x297a
    movk    x4, #0x7141, lsl #16
    mov     x5, #25
    mov     x6, #5000
    bl      SYM(mako_zk_tx_submit_step)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Ltzw_fail

    mov     x0, #0
    b       .Ltzw_ret
.Ltzw_fail:
    mov     x0, #1
.Ltzw_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_proposer_zk_worker
