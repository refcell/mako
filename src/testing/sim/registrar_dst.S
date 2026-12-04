/* Multi-enclave Nitro TEE registrar, CRL revocation, idempotent prover-service,
 * and L2 RPC cache reorg Deterministic Simulation Testing (DST). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/host/host_defs.inc"
#include "sim_defs.inc"

SECTION_RODATA
L_regd_ns:  .ascii "base"

.text
.p2align 2

/* 1. void mako_sim_reg_init(MakoRegDstState *st, u64 seed). */
FN_BEGIN mako_sim_reg_init
    stp     x1, xzr, [x0, #REGD_SEED]
    stp     xzr, xzr, [x0, #REGD_REGISTERED]
    stp     xzr, xzr, [x0, #REGD_CRL_REVOKES]
    stp     xzr, xzr, [x0, #REGD_PROOFS_REPLAY]
    stp     xzr, xzr, [x0, #REGD_CACHE_REORGS]
    movz    x2, #0x79b9
    movk    x2, #0x9e37, lsl #16
    movk    x2, #0x4731, lsl #32
    movk    x2, #0x5245, lsl #48
    eor     x2, x2, x1
    stp     x2, xzr, [x0, #REGD_DIGEST]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_sim_reg_init

/* 2. void mako_sim_reg_mix(MakoRegDstState *st, u64 v1, u64 v2). */
FN_BEGIN mako_sim_reg_mix
    ldr     x3, [x0, #REGD_DIGEST]
    eor     x3, x3, x1
    ror     x3, x3, #17
    add     x3, x3, x2
    eor     x3, x3, x3, lsr #11
    str     x3, [x0, #REGD_DIGEST]
    ret
FN_END mako_sim_reg_mix

/* 3. void mako_sim_reg_fill_certs(MakoRegCertEntry *certs, u64 revoke, u64 now_s).
 * Populates a 3-cert Nitro chain: [0]=leaf, [1]=intermediate, [2]=root (kind=0). */
FN_BEGIN mako_sim_reg_fill_certs
    add     x3, x2, #3600           /* exp_ts = now_s + 3600 */
    mov     x4, #1
    mov     x5, #2
    cmp     x1, #0
    cset    x6, ne                  /* REG_CRL_REVOKED (1) if revoke!=0 else CLEAN (0) */
    /* cert[0]: leaf (kind=2) */
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     x5, x6, [x0, #RCERT_KIND]
    stp     x3, xzr, [x0, #RCERT_EXP_TS]
    /* cert[1]: intermediate (kind=1, always clean) */
    add     x7, x0, #64
    stp     xzr, xzr, [x7, #0]
    stp     xzr, xzr, [x7, #16]
    stp     x4, xzr, [x7, #RCERT_KIND]
    stp     x3, xzr, [x7, #RCERT_EXP_TS]
    /* cert[2]: root (kind=0, skipped by CRL evaluator) */
    add     x7, x0, #128
    stp     xzr, xzr, [x7, #0]
    stp     xzr, xzr, [x7, #16]
    stp     xzr, xzr, [x7, #RCERT_KIND]
    stp     x3, xzr, [x7, #RCERT_EXP_TS]
    ret
FN_END mako_sim_reg_fill_certs

/* 4. void mako_sim_reg_fill_slots(MakoRegSlot *slots, u64 round_idx, u64 unres_mask).
 * Populates 4 enclave slots: [0]=active resolved, [1]=new resolved, [2]=orphan, [3]=cond unres. */
FN_BEGIN mako_sim_reg_fill_slots
    mov     x3, #1
    mov     x4, #3                  /* REG_OBS_NO_ATTEST */
    mov     x5, #5                  /* grace_age > ttl(2) */
    cmp     x2, #0
    cset    x6, ne                  /* slot3 obs: UNREACHABLE(1) if unres!=0 else RESOLVED(0) */
    /* slot[0]: active on-chain, resolved */
    add     x7, x1, #1
    stp     x7, xzr, [x0, #0]
    stp     xzr, x7, [x0, #16]
    stp     x3, xzr, [x0, #RSLOT_ONCHAIN_REG]
    stp     xzr, xzr, [x0, #RSLOT_GRACE_AGE]
    /* slot[1]: unregistered new enclave, resolved */
    add     x8, x0, #64
    add     x7, x1, #2
    stp     x7, xzr, [x8, #0]
    stp     xzr, x7, [x8, #16]
    stp     xzr, xzr, [x8, #RSLOT_ONCHAIN_REG]
    stp     xzr, xzr, [x8, #RSLOT_GRACE_AGE]
    /* slot[2]: on-chain orphan past grace period */
    add     x8, x0, #128
    add     x7, x1, #3
    stp     x7, xzr, [x8, #0]
    stp     xzr, x7, [x8, #16]
    stp     x3, x4, [x8, #RSLOT_ONCHAIN_REG]
    stp     x5, xzr, [x8, #RSLOT_GRACE_AGE]
    /* slot[3]: on-chain, optionally unresolved instance */
    add     x8, x0, #192
    add     x7, x1, #4
    stp     x7, xzr, [x8, #0]
    stp     xzr, x7, [x8, #16]
    stp     x3, x6, [x8, #RSLOT_ONCHAIN_REG]
    stp     xzr, xzr, [x8, #RSLOT_GRACE_AGE]
    ret
FN_END mako_sim_reg_fill_slots

/* 5. void mako_sim_reg_seed_signer20(u8 out20[20], u64 seed, u64 round_idx). */
FN_BEGIN mako_sim_reg_seed_signer20
    orr     x3, x1, #1              /* guarantee non-zero signer address */
    eor     x4, x2, x3
    stp     x3, x4, [x0, #0]
    add     w5, w2, #7
    str     w5, [x0, #16]
    ret
FN_END mako_sim_reg_seed_signer20

/* 6. void mako_sim_reg_fill_blk(MakoRpcCacheEntry *blk, u64 bnum, u64 htag, u64 ptag). */
FN_BEGIN mako_sim_reg_fill_blk
    stp     x1, xzr, [x0, #RCENT_BLOCK_NUM]
    stp     xzr, xzr, [x0, #RCENT_LAST_USE]
    stp     x2, xzr, [x0, #RCENT_BLOCK_HASH]
    stp     xzr, xzr, [x0, #RCENT_BLOCK_HASH + 16]
    stp     x3, xzr, [x0, #RCENT_PARENT_HASH]
    stp     xzr, xzr, [x0, #RCENT_PARENT_HASH + 16]
    stp     x2, x3, [x0, #RCENT_OUTPUT_ROOT]
    stp     xzr, xzr, [x0, #RCENT_OUTPUT_ROOT + 16]
    ret
FN_END mako_sim_reg_fill_blk

/* 7. i64 mako_sim_reg_step_crl_reconcile(MakoRegDstState *st, u64 round_idx,
 *                                        u64 crl_revoke, u64 unres_mask,
 *                                        u64 *out_crl_clean) -> 0 / ERR. */
FN_BEGIN mako_sim_reg_step_crl_reconcile
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64]=rev, [72]=errs, [80]=n_reg, [88]=n_dereg, [96..287]=certs[3], [288..543]=slots[4] */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x2                 /* crl_revoke */
    mov     x22, x3                 /* unres_mask */
    mov     x23, x4                 /* out_crl_clean */
    add     x0, sp, #96
    mov     x1, x21
    mov     x2, #1000
    bl      SYM(mako_sim_reg_fill_certs)
    add     x0, sp, #96
    mov     x1, #3
    mov     x2, #1000
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_reg_eval_crl_chain)
    cbnz    x21, .Lrcr_chk_rev
    cbnz    x0, .Lrcr_fail
    mov     x24, #1                 /* crl_clean = 1 */
    b       .Lrcr_rec
.Lrcr_chk_rev:
    cmn     x0, #15                 /* MUST be MAKO_ERR_CRYPTO */
    b.ne    .Lrcr_fail
    ldr     x1, [sp, #64]
    cbz     x1, .Lrcr_fail
    mov     x24, #0                 /* crl_clean = 0 */
    ldr     x2, [x19, #REGD_CRL_REVOKES]
    add     x2, x2, #1
    str     x2, [x19, #REGD_CRL_REVOKES]
.Lrcr_rec:
    str     x24, [x23]
    add     x0, sp, #288
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_sim_reg_fill_slots)
    add     x0, sp, #288
    mov     x1, #4
    mov     x2, #2                  /* grace_ttl = 2 */
    mov     x3, x24                 /* crl_clean */
    add     x4, sp, #80             /* &n_reg */
    add     x5, sp, #88             /* &n_dereg */
    bl      SYM(mako_reg_reconcile_batch)
    cbnz    x0, .Lrcr_fail
    ldr     x1, [sp, #80]           /* n_reg */
    ldr     x2, [sp, #88]           /* n_dereg */
    /* SAFETY: dirty CRL MUST never register any signer. */
    cbnz    x24, .Lrcr_chk_unres
    cbnz    x1, .Lrcr_bad_final
    b       .Lrcr_tally
.Lrcr_chk_unres:
    /* SAFETY: unresolved instance with clean CRL MUST defer orphan deregister. */
    cbz     x22, .Lrcr_tally
    cbnz    x2, .Lrcr_fail
.Lrcr_tally:
    ldr     x3, [x19, #REGD_REGISTERED]
    add     x3, x3, x1
    str     x3, [x19, #REGD_REGISTERED]
    ldr     x4, [x19, #REGD_DEREGISTERED]
    add     x4, x4, x2
    str     x4, [x19, #REGD_DEREGISTERED]
    mov     x0, #MAKO_OK
    b       .Lrcr_ret
.Lrcr_bad_final:
    ldr     x3, [x19, #REGD_REVOKED_FINAL]
    add     x3, x3, #1
    str     x3, [x19, #REGD_REVOKED_FINAL]
.Lrcr_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrcr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_sim_reg_step_crl_reconcile

/* 8a. i64 mako_sim_reg_purge_check(st, table[4], sid32, round_idx) -> 0 / ERR.
 * Marks slot 0 SUCCEEDED with revoked signer20, purges by signer, and asserts NOT_FOUND. */
FN_BEGIN mako_sim_reg_purge_check
    sub     sp, sp, #224
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..71]=signer20, [72]=purged, [80..207]=out_slot(128B) */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* table */
    mov     x21, x2                 /* sid */
    mov     x22, x3                 /* round_idx */
    ldr     x1, [x19, #REGD_SEED]
    add     x0, sp, #48
    mov     x2, x22
    bl      SYM(mako_sim_reg_seed_signer20)
    mov     x3, #PSRV_ST_SUCCEEDED
    str     x3, [x20, #PSES_STATUS]
    add     x0, x20, #PSES_TEE_SIGNER
    add     x1, sp, #48
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    mov     x1, #4
    add     x2, sp, #48
    add     x3, sp, #72
    bl      SYM(mako_psrv_delete_by_tee_signer)
    cbnz    x0, .Lrpc_fail
    ldr     x1, [sp, #72]
    cmp     x1, #1
    b.ne    .Lrpc_bad_final
    ldr     x2, [x19, #REGD_PROOFS_PURGED]
    add     x2, x2, x1
    str     x2, [x19, #REGD_PROOFS_PURGED]
    mov     x0, x20
    mov     x1, #4
    mov     x2, x21
    add     x3, sp, #80
    bl      SYM(mako_psrv_get_proof)
    cmn     x0, #13                 /* MUST be MAKO_ERR_NOT_FOUND */
    b.ne    .Lrpc_bad_final
    mov     x0, #MAKO_OK
    b       .Lrpc_ret
.Lrpc_bad_final:
    ldr     x3, [x19, #REGD_REVOKED_FINAL]
    add     x3, x3, #1
    str     x3, [x19, #REGD_REVOKED_FINAL]
.Lrpc_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrpc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #224
    ret
FN_END mako_sim_reg_purge_check

/* 8b. i64 mako_sim_reg_step_prover(MakoRegDstState *st, u64 round_idx, u64 crl_clean) -> 0 / ERR.
 * Exercises idempotent session creation, replay, collision guard, and revoked-signer purge. */
FN_BEGIN mako_sim_reg_step_prover
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..575]=table[4](512B), [576..607]=sid, [608..639]=root32 */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x2                 /* crl_clean */
    add     x0, sp, #64
    mov     x1, #512
    bl      SYM(mako_bytes_zero)
    ldr     x22, [x19, #REGD_SEED]
    add     x1, sp, #608
    stp     x22, x20, [x1, #0]
    stp     x20, x22, [x1, #16]
    add     x0, sp, #576
    ADR_PAGE(x1, L_regd_ns)
    ADD_PAGEOFF(x1, L_regd_ns)
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #608
    bl      SYM(mako_psrv_derive_session_id)
    cbnz    x0, .Lrpv_fail
    /* Create session (proof_type=0 TEE). */
    add     x0, sp, #64
    mov     x1, #4
    add     x2, sp, #576
    lsl     x3, x20, #4
    mov     x4, #10
    mov     x5, #0
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_CREATED
    b.ne    .Lrpv_fail
    /* Idempotent replay -> EXISTING. */
    add     x0, sp, #64
    mov     x1, #4
    add     x2, sp, #576
    lsl     x3, x20, #4
    mov     x4, #10
    mov     x5, #0
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_REPLAYED
    b.ne    .Lrpv_fail
    /* Mismatched num_blks -> COLLISION. */
    add     x0, sp, #64
    mov     x1, #4
    add     x2, sp, #576
    lsl     x3, x20, #4
    mov     x4, #11
    mov     x5, #0
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_psrv_prove_block_range)
    cmp     x0, #PSRV_OUT_ID_COLLISION
    b.ne    .Lrpv_fail
    /* Tally create + 2 replays/guards. */
    ldr     x1, [x19, #REGD_PROOFS_NEW]
    add     x1, x1, #1
    str     x1, [x19, #REGD_PROOFS_NEW]
    ldr     x2, [x19, #REGD_PROOFS_REPLAY]
    add     x2, x2, #2
    str     x2, [x19, #REGD_PROOFS_REPLAY]
    cbnz    x21, .Lrpv_ok
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #576
    mov     x3, x20
    bl      SYM(mako_sim_reg_purge_check)
    b       .Lrpv_ret
.Lrpv_ok:
    mov     x0, #MAKO_OK
    b       .Lrpv_ret
.Lrpv_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrpv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_sim_reg_step_prover

/* 9. i64 mako_sim_reg_step_rcache(MakoRegDstState *st, u64 round_idx, u64 reorg) -> 0 / ERR.
 * Exercises metered LRU cache + automatic parent-hash reorg suffix invalidation. */
FN_BEGIN mako_sim_reg_step_rcache
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=reorged, [64..127]=cache, [128..639]=entries[4],
     * [640..767]=blk, [768..895]=out_blk */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x2                 /* inject_reorg */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #4
    bl      SYM(mako_rcache_init)
    cbnz    x0, .Lrch_fail
    lsl     x22, x20, #3
    add     x22, x22, #100          /* base_blk = 100 + round*8 */
    /* Insert base_blk, base_blk+1, base_blk+2. */
    add     x0, sp, #640
    mov     x1, x22
    mov     x2, #0x101
    mov     x3, #0x100
    bl      SYM(mako_sim_reg_fill_blk)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #48
    bl      SYM(mako_rcache_check_reorg_and_put)
    cbnz    x0, .Lrch_fail
    add     x0, sp, #640
    add     x1, x22, #1
    mov     x2, #0x102
    mov     x3, #0x101
    bl      SYM(mako_sim_reg_fill_blk)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #48
    bl      SYM(mako_rcache_check_reorg_and_put)
    cbnz    x0, .Lrch_fail
    add     x0, sp, #640
    add     x1, x22, #2
    mov     x2, #0x103
    mov     x3, #0x102
    bl      SYM(mako_sim_reg_fill_blk)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #48
    bl      SYM(mako_rcache_check_reorg_and_put)
    cbnz    x0, .Lrch_fail
    cbz     x21, .Lrch_ok
    /* Inject fork at base_blk+1 with mismatched parent_hash -> MUST purge base_blk+2! */
    add     x0, sp, #640
    add     x1, x22, #1
    mov     x2, #0x202
    mov     x3, #0x999
    bl      SYM(mako_sim_reg_fill_blk)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #48
    bl      SYM(mako_rcache_check_reorg_and_put)
    cbnz    x0, .Lrch_fail
    ldr     x1, [sp, #48]
    cmp     x1, #1
    b.ne    .Lrch_fail
    add     x0, sp, #64
    add     x1, x22, #2
    add     x2, sp, #768
    bl      SYM(mako_rcache_get)
    cmn     x0, #13                 /* stale base_blk+2 MUST be purged */
    b.ne    .Lrch_fail
    ldr     x2, [x19, #REGD_CACHE_REORGS]
    add     x2, x2, #1
    str     x2, [x19, #REGD_CACHE_REORGS]
.Lrch_ok:
    mov     x0, #MAKO_OK
    b       .Lrch_ret
.Lrch_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrch_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_sim_reg_step_rcache

/* 10. i64 mako_sim_reg_run_round(MakoRegDstState *st, u64 round_idx, u64 rng) -> 0 / ERR. */
FN_BEGIN mako_sim_reg_run_round
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=crl_clean */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x2                 /* rng */
    and     x3, x21, #3
    cmp     x3, #0
    cset    x2, eq                  /* crl_revoke: 25% of rounds */
    ubfx    x3, x21, #2, #1         /* unres_mask: 50% of rounds */
    add     x4, sp, #48
    bl      SYM(mako_sim_reg_step_crl_reconcile)
    cbnz    x0, .Lrrr_ret
    ldr     x22, [sp, #48]          /* crl_clean */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_sim_reg_step_prover)
    cbnz    x0, .Lrrr_ret
    mov     x0, x19
    mov     x1, x20
    ubfx    x2, x21, #3, #1         /* inject_reorg: 50% of rounds */
    bl      SYM(mako_sim_reg_step_rcache)
    cbnz    x0, .Lrrr_ret
    ldr     x1, [x19, #REGD_ROUNDS]
    add     x1, x1, #1
    str     x1, [x19, #REGD_ROUNDS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sim_reg_mix)
    mov     x0, #MAKO_OK
.Lrrr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_reg_run_round

/* 11. i64 mako_sim_registrar_run(MakoRegDstState *st, u64 seed, u64 rounds) -> 0 / ERR.
 * Safety theorem: returning MAKO_OK guarantees st->revoked_final == 0. */
FN_BEGIN mako_sim_registrar_run
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=MakoPrng(32B) */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* seed */
    mov     x21, x2                 /* rounds */
    cbz     x21, .Lsrr_inv
    cmp     x21, #64
    b.hi    .Lsrr_inv
    bl      SYM(mako_sim_reg_init)
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_prng_seed)
    mov     x22, #0                 /* i = 0 */
.Lsrr_loop:
    cmp     x22, x21
    b.hs    .Lsrr_done
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_sim_reg_run_round)
    cbnz    x0, .Lsrr_ret
    add     x22, x22, #1
    b       .Lsrr_loop
.Lsrr_done:
    ldr     x1, [x19, #REGD_REVOKED_FINAL]
    cbnz    x1, .Lsrr_bad
    mov     x0, #MAKO_OK
    b       .Lsrr_ret
.Lsrr_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lsrr_ret
.Lsrr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsrr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_sim_registrar_run

/* 12. i64 mako_sim_registrar_swarm(u64 first_seed, u64 count, u64 *out_xor) -> 0 / ERR. */
FN_BEGIN mako_sim_registrar_swarm
    sub     sp, sp, #192
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..191]=MakoRegDstState(128B) */
    mov     x19, x0                 /* cur_seed */
    mov     x20, x1                 /* remaining */
    mov     x21, x2                 /* out_xor */
    mov     x22, #0                 /* xor_acc */
    cbz     x20, .Lsrs_inv
    cmp     x20, #256
    b.hi    .Lsrs_inv
.Lsrs_loop:
    cbz     x20, .Lsrs_done
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, #8
    bl      SYM(mako_sim_registrar_run)
    cbnz    x0, .Lsrs_ret
    ldr     x3, [sp, #64 + REGD_DIGEST]
    eor     x22, x22, x3
    add     x19, x19, #1
    sub     x20, x20, #1
    b       .Lsrs_loop
.Lsrs_done:
    str     x22, [x21]
    mov     x0, #MAKO_OK
    b       .Lsrs_ret
.Lsrs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsrs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #192
    ret
FN_END mako_sim_registrar_swarm
