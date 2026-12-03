/* OP Stack / Base multi-block L2 fault-proof derivation-to-execution bridge in AArch64.
 * Bridges BootInfo -> validated multi-block L2 transitions -> OutputV0, MPT withdrawals
 * root verification, IntermediateRootSampler checkpoints, and Keccak-256 ProofJournal. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "client_defs.inc"

/* i64 mako_proof_tr_validate_step(const MakoL2Transition *prev, const MakoL2Transition *next,
 *                                 u64 block_time_s, u64 gas_limit) -> 0 / MAKO_ERR_INVALID.
 * Checks: block_time_s != 0, next.block_num == prev.block_num + 1 (no wrap),
 *         next.timestamp == prev.timestamp + block_time_s (no wrap),
 *         next.l1_origin_num >= prev.l1_origin_num, next.gas_used <= gas_limit. */
FN_BEGIN mako_proof_tr_validate_step
    cbz     x2, .Ltvs_bad
    ldp     x4, x5, [x0, #L2TR_BLOCK_NUM]      /* x4 = prev.num, x5 = prev.ts */
    ldp     x6, x7, [x1, #L2TR_BLOCK_NUM]      /* x6 = next.num, x7 = next.ts */
    adds    x8, x4, #1
    b.cs    .Ltvs_bad
    cmp     x6, x8
    b.ne    .Ltvs_bad
    adds    x8, x5, x2
    b.cs    .Ltvs_bad
    cmp     x7, x8
    b.ne    .Ltvs_bad
    ldr     x4, [x0, #L2TR_L1_ORIGIN_NUM]      /* prev.l1_origin */
    ldp     x6, x7, [x1, #L2TR_L1_ORIGIN_NUM]  /* next.l1_origin, next.gas_used */
    cmp     x6, x4
    b.lo    .Ltvs_bad
    cmp     x7, x3
    b.hi    .Ltvs_bad
    mov     x0, #MAKO_OK
    ret
.Ltvs_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_tr_validate_step

/* i64 mako_proof_tr_verify_output(const MakoL2Transition *tr, const MakoWitnessStore *store,
 *                                 u8 out_root[32]) -> 0 / ERR.
 * Verifies L2ToL1MessagePasser storageRoot against tr->state_root via MPT witness proof,
 * confirms equality with tr->withdraw_root, then computes OutputV0 root. */
FN_BEGIN mako_proof_tr_verify_output
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = verified withdrawals_root[32] */
    mov     x19, x0                            /* tr */
    mov     x20, x2                            /* out_root */
    add     x0, x19, #L2TR_STATE_ROOT
    add     x2, sp, #32
    bl      SYM(mako_mpt_verify_l2_withdrawals_root)
    cbnz    x0, .Ltvo_ret
    add     x0, sp, #32
    add     x1, x19, #L2TR_WITHDRAW_ROOT
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Ltvo_crypto
    mov     x0, x20
    add     x1, x19, #L2TR_STATE_ROOT
    add     x2, x19, #L2TR_WITHDRAW_ROOT
    add     x3, x19, #L2TR_BLOCK_HASH
    bl      SYM(mako_proof_output_root_v0)
    mov     x0, #MAKO_OK
    b       .Ltvo_ret
.Ltvo_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Ltvo_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_proof_tr_verify_output

/* i64 mako_proof_tr_apply_batch(const MakoClientCallbacks *cb, const MakoBootInfo *boot,
 *                               MakoL2Transition *cur_tr, u64 block_time_s,
 *                               u64 gas_limit, u8 out_root[32]) -> 0 / ERR.
 * Snapshots prev_tr, executes one derive+exec client step, validates transition invariants,
 * and computes OutputV0 root into out_root[32]. */
FN_BEGIN mako_proof_tr_apply_batch
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..191] = prev_tr snapshot (128B) */
    mov     x19, x0                            /* cb */
    mov     x20, x1                            /* boot */
    mov     x21, x2                            /* cur_tr */
    mov     x22, x3                            /* block_time_s */
    mov     x23, x4                            /* gas_limit */
    mov     x24, x5                            /* out_root */
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #L2TR_SIZE
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_proof_client_step)
    cbnz    x0, .Ltab_ret
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_proof_tr_validate_step)
    cbnz    x0, .Ltab_ret
    mov     x0, x24
    add     x1, x21, #L2TR_STATE_ROOT
    add     x2, x21, #L2TR_WITHDRAW_ROOT
    add     x3, x21, #L2TR_BLOCK_HASH
    bl      SYM(mako_proof_output_root_v0)
    mov     x0, #MAKO_OK
.Ltab_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_proof_tr_apply_batch

/* i64 mako_proof_tr_run_sampled(const MakoClientCallbacks *cb, const MakoBootInfo *boot,
 *                               MakoL2Transition *cur_tr, MakoRootSampler *sampler,
 *                               u64 count, u64 block_time_s, u64 gas_limit,
 *                               u8 out_final_root[32]) -> 0 / ERR.
 * Advances count >= 1 validated L2 transitions, pushing every OutputV0 root into sampler,
 * and enforces the OP Stack fault-proof epilogue claim on the final block and root. */
FN_BEGIN mako_proof_tr_run_sampled
    cbz     x4, .Ltrs_empty
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                            /* cb */
    mov     x20, x1                            /* boot */
    mov     x21, x2                            /* cur_tr */
    mov     x22, x3                            /* sampler */
    mov     x23, x4                            /* remaining blocks */
    mov     x24, x5                            /* block_time_s */
    mov     x25, x6                            /* gas_limit */
    mov     x26, x7                            /* out_final_root */
.Ltrs_loop:
    cbz     x23, .Ltrs_epilogue
    sub     x23, x23, #1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_proof_tr_apply_batch)
    cbnz    x0, .Ltrs_ret
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_proof_sampler_push)
    cbnz    x0, .Ltrs_ret
    b       .Ltrs_loop
.Ltrs_epilogue:
    ldr     x0, [x21, #L2TR_BLOCK_NUM]
    mov     x1, x26
    mov     x2, x20
    bl      SYM(mako_proof_epilogue_validate)
.Ltrs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ltrs_empty:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_tr_run_sampled

/* i64 mako_proof_tr_prove_journal(const MakoTransitionRun *run, u8 out_final_root[32],
 *                                 u8 out_journal[32], u64 *out_interm_cnt) -> 0 / ERR.
 * Full fault-proof pipeline: BootInfo load -> safe OutputV0 decode -> sampler init ->
 * multi-block validated L2 transition loop + epilogue -> sampler finish -> journal hash. */
FN_BEGIN mako_proof_tr_prove_journal
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..191]  = cur_tr (MakoL2Transition, 128B)
     * [sp,#192..231] = sampler (MakoRootSampler, 40B) */
    mov     x19, x0                            /* run */
    mov     x20, x1                            /* out_final_root */
    mov     x21, x2                            /* out_journal */
    mov     x22, x3                            /* out_interm_cnt */
    ldr     x0, [x19, #TRRUN_ORACLE_VT]
    ldr     x23, [x19, #TRRUN_BOOT]            /* boot */
    mov     x1, x23
    bl      SYM(mako_proof_boot_load)
    cbnz    x0, .Ltpj_ret
    ldr     x1, [x23, #BOOT_CLAIMED_BLOCK]
    ldr     x2, [x19, #TRRUN_SAFE_BLOCK]
    cmp     x1, x2
    b.ls    .Ltpj_inv
    sub     x24, x1, x2                        /* count = claimed - safe >= 1 */
    ldr     x3, [x19, #TRRUN_MAX_BLOCKS]
    cmp     x24, x3
    b.hi    .Ltpj_bnd
    ldr     x0, [x19, #TRRUN_ORACLE_VT]
    add     x1, x23, #BOOT_AGREED_OUT_ROOT
    add     x2, sp, #64
    bl      SYM(mako_proof_fetch_safe_output)
    cbnz    x0, .Ltpj_ret
    ldp     x1, x2, [x19, #TRRUN_SAFE_BLOCK]   /* safe_block, safe_timestamp */
    ldr     x3, [x19, #TRRUN_SAFE_L1_ORIGIN]
    stp     x1, x2, [sp, #64 + L2TR_BLOCK_NUM]
    stp     x3, xzr, [sp, #64 + L2TR_L1_ORIGIN_NUM]
    add     x0, sp, #192
    ldr     x1, [x19, #TRRUN_INTERM_INTERVAL]
    ldr     x2, [x19, #TRRUN_INTERM_ROOTS]
    ldr     x3, [x19, #TRRUN_INTERM_CAP]
    bl      SYM(mako_proof_sampler_init)
    cbnz    x0, .Ltpj_ret
    ldr     x0, [x19, #TRRUN_CB]
    mov     x1, x23
    add     x2, sp, #64
    add     x3, sp, #192
    mov     x4, x24
    ldp     x5, x6, [x19, #TRRUN_BLOCK_TIME_S] /* block_time_s, gas_limit */
    mov     x7, x20
    bl      SYM(mako_proof_tr_run_sampled)
    cbnz    x0, .Ltpj_ret
    add     x0, sp, #192
    mov     x1, x22
    bl      SYM(mako_proof_sampler_finish)
    cbnz    x0, .Ltpj_ret
    mov     x0, x21
    mov     x1, x23
    ldp     x2, x3, [x19, #TRRUN_SCHEDULE_ID]  /* schedule_id, proposer */
    ldr     x4, [x19, #TRRUN_INTERM_ROOTS]
    ldr     x5, [x22]
    bl      SYM(mako_proof_journal_hash)
    mov     x0, #MAKO_OK
    b       .Ltpj_ret
.Ltpj_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ltpj_ret
.Ltpj_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Ltpj_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_proof_tr_prove_journal
