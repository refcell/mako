/* End-to-end Base L2 DST: L1 -> Derivation -> L2 Execution -> Proposer -> Challenger -> Bonds.
 *
 * Unites l1_head_deriver, intermediate_roots PipelineCursor, OutputV0 Keccak-256, proposer
 * pipeline scheduling, challenger scanner, challenger dispute-attempt driver (including TEE->ZK
 * fallback), DelayedWETH maturity classification, and BondLedger ETH conservation across seeded
 * multi-epoch simulations with fault injection (L1 reorgs, Byzantine roots, TEE prover failures).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../proof/client/client_defs.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* void mako_sim_e2e_init(MakoE2eState *st, u64 seed). */
FN_BEGIN mako_sim_e2e_init
    mov     x2, #1000                       /* initial L1 block number */
    movz    x3, #0xf100
    movk    x3, #0x6553, lsl #16            /* initial L1 ts = 1700000000 */
    stp     x1, x2, [x0, #E2E_SEED]
    stp     x3, xzr, [x0, #E2E_L1_TS]
    stp     xzr, xzr, [x0, #E2E_ANCHOR_L2]
    stp     xzr, xzr, [x0, #E2E_REORGS]
    stp     xzr, xzr, [x0, #E2E_PROP_BAD]
    stp     xzr, xzr, [x0, #E2E_SETTLED]
    stp     x1, xzr, [x0, #E2E_DIGEST]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_sim_e2e_init

/* i64 mako_sim_e2e_l1_step(MakoL1BlockRef *l1_cur, u64 rnd, u64 *out_reorg) -> 0 / ERR.
 * Advances L1 by one 12s block with optional reorg fault (12.5%), verifies chain link + slot. */
FN_BEGIN mako_sim_e2e_l1_step
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..55]=slot, [64..191]=child MakoL1BlockRef(128B) */
    mov     x19, x0                         /* l1_cur */
    mov     x20, x1                         /* rnd */
    mov     x21, x2                         /* out_reorg */
    /* Populate child.parent_hash = l1_cur.hash (32B) and child.hash = hash ^ rnd. */
    ldp     x4, x5, [x19, #L1REF_HASH]
    ldp     x6, x7, [x19, #L1REF_HASH + 16]
    stp     x4, x5, [sp, #64 + L1REF_PARENT_HASH]
    stp     x6, x7, [sp, #64 + L1REF_PARENT_HASH + 16]
    eor     x8, x4, x20
    and     x9, x20, #7
    cmp     x9, #7
    cset    x22, eq                         /* reorg fault when (rnd & 7) == 7 */
    eor     x10, x8, #0x3f
    csel    x8, x10, x8, eq
    stp     x8, x5, [sp, #64 + L1REF_HASH]
    stp     x6, x7, [sp, #64 + L1REF_HASH + 16]
    ldp     x4, x5, [x19, #L1REF_NUMBER]    /* parent num, ts */
    add     x4, x4, #1
    add     x5, x5, #12
    stp     x4, x5, [sp, #64 + L1REF_NUMBER]
    and     x6, x20, #3                     /* blob_count in 0..3 */
    mov     x7, #6                          /* max_blobs = 6 */
    stp     x6, x7, [sp, #64 + L1REF_BLOB_COUNT]
    stp     x8, x5, [sp, #64 + L1REF_BEACON_ROOT]
    stp     xzr, xzr, [sp, #64 + L1REF_BEACON_ROOT + 16]
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_l1_verify_chain_link)
    cbnz    x0, .Le1_ret
    ldr     x0, [sp, #64 + L1REF_TIMESTAMP]
    movz    x1, #0x3057
    movk    x1, #0x5fc6, lsl #16            /* beacon genesis ts = 1606824023 */
    mov     x2, #12
    add     x3, sp, #48
    bl      SYM(mako_l1_beacon_slot)
    cbnz    x0, .Le1_ret
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #L1REF_SIZE
    bl      SYM(mako_bytes_copy)
    str     x22, [x21]
    mov     x0, #MAKO_OK
.Le1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_sim_e2e_l1_step

/* i64 mako_sim_e2e_derive_exec(MakoPipelineCursor *cur, u64 l1_num, u64 l1_ts,
 *                              u64 next_l2, u64 rnd, u8 *out_honest_root) -> 0 / ERR.
 * Derives & executes L2 block next_l2, hashes OutputV0, and advances PipelineCursor. */
FN_BEGIN mako_sim_e2e_derive_exec
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..95]=state_root, [96..127]=withdraw_root, [128..159]=blk_hash, [160..223]=tip(64B) */
    mov     x19, x0                         /* cur */
    mov     x20, x1                         /* l1_num */
    mov     x21, x2                         /* l1_ts */
    mov     x22, x3                         /* next_l2 */
    mov     x23, x4                         /* rnd */
    mov     x24, x5                         /* out_honest_root */
    stp     x22, x23, [sp, #64]
    stp     x20, x21, [sp, #80]
    eor     x8, x23, #0x0f
    stp     x8, x22, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    eor     x9, x23, #0xf0
    stp     x9, x20, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    mov     x0, x24
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_proof_output_root_v0)
    /* Build MakoTipEntry(64B) at [sp,#160] and advance PipelineCursor. */
    add     x10, x21, #4
    stp     x20, x22, [sp, #160 + TIP_L1_ORIGIN]
    stp     x10, xzr, [sp, #160 + TIP_L2_TIMESTAMP]
    ldp     x4, x5, [x24, #0]
    ldp     x6, x7, [x24, #16]
    stp     x4, x5, [sp, #160 + TIP_OUTPUT_ROOT]
    stp     x6, x7, [sp, #160 + TIP_OUTPUT_ROOT + 16]
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_pcur_advance)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_sim_e2e_derive_exec

/* i64 mako_sim_e2e_build_proposal(u64 start_l2, u64 l2_safe, const u8 *honest_root,
 *                                 u64 rnd, u64 l1_ts, MakoScanGame *out_game) -> 1|2|0|ERR.
 * Schedules aligned interval via mako_prop_next_target and injects 25% Byzantine root fault.
 * Returns 1 (honest proposal), 2 (Byzantine proposal), 0 (none ready), or < 0 on error. */
FN_BEGIN mako_sim_e2e_build_proposal
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..127]=MakoIntervalCfg(64B), [128..159]=MakoProofTarget(32B) */
    mov     x19, x0                         /* start_l2 */
    mov     x20, x1                         /* l2_safe */
    mov     x21, x2                         /* honest_root */
    mov     x22, x3                         /* rnd */
    mov     x23, x4                         /* l1_ts */
    mov     x24, x5                         /* out_game */
    mov     x6, #16                         /* denim_block = 16 */
    mov     x7, #4                          /* block_interval = 4 */
    mov     x8, #1                          /* inter_interval = 1 */
    stp     x6, x7, [sp, #64 + PIV_DENIM_BLOCK]
    stp     x8, x7, [sp, #64 + PIV_SLOW_INTER_IV]
    stp     x8, x20, [sp, #64 + PIV_FAST_INTER_IV]
    stp     x7, xzr, [sp, #64 + PIV_MAX_PENDING]
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #128
    bl      SYM(mako_prop_next_target)
    cmp     x0, #1
    b.ne    .Lebp_ret
    /* Copy honest_root to out_game->claimed_root; flip byte 0 on Byzantine fault (rnd&3==3). */
    ldp     x4, x5, [x21, #0]
    ldp     x6, x7, [x21, #16]
    and     x8, x22, #3
    cmp     x8, #3
    eor     x9, x4, #0xff
    csel    x4, x9, x4, eq
    mov     x10, #1
    mov     x11, #2
    csel    x0, x11, x10, eq                /* ret = 2 if Byzantine, else 1 */
    stp     x4, x5, [x24, #SGAM_CLAIMED_ROOT]
    stp     x6, x7, [x24, #SGAM_CLAIMED_ROOT + 16]
    mov     x4, #42                         /* game_type = 42 */
    stp     x4, xzr, [x24, #SGAM_GAME_TYPE] /* status = FDG_IN_PROGRESS(0) */
    ldp     x5, x6, [sp, #128 + PTGT_START_BLOCK]
    stp     x5, x6, [x24, #SGAM_START_BLOCK]
    mov     x7, #4                          /* interval = 4 */
    mov     x8, #1                          /* tee_present = 1 */
    stp     x7, x8, [x24, #SGAM_INTERVAL]
    stp     xzr, xzr, [x24, #SGAM_ZK_PRESENT]
    mov     x9, #ANCHOR_FLG_RESPECTED
    stp     x9, x23, [x24, #SGAM_FLAGS]
    stp     xzr, xzr, [x24, #112]
.Lebp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_sim_e2e_build_proposal

/* i64 mako_sim_e2e_drive_dispute(u64 game_id, u64 l1_ts, u64 rnd, u64 *out_zk_fb) -> 0 / ERR.
 * Drives challenger MakoDisputeAttempt through TEE nullify or TEE-failure -> ZK challenge. */
FN_BEGIN mako_sim_e2e_drive_dispute
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..111]=MakoDisputeAttempt(64B) */
    mov     x19, x1                         /* l1_ts */
    and     x20, x2, #1                     /* tee_fail_fault = rnd & 1 */
    mov     x21, x3                         /* out_zk_fb */
    mov     x1, x0                          /* game_id */
    add     x0, sp, #48
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_NULLIFY
    mov     x4, x19
    mov     x5, #(DA_FLG_HAS_ZK_FALLBACK | DA_FLG_FB_CHALLENGE)
    bl      SYM(mako_cdrv_attempt_init)
    cbnz    x0, .Ledd_fail
    cbz     x20, .Ledd_prove_ok
    /* Inject TEE prover failure -> chain check switches to ZK fallback -> reprove starts. */
    add     x0, sp, #48
    mov     x1, #2                          /* prover failed */
    bl      SYM(mako_cdrv_apply_prover)
    cmp     x0, #DACT_CHECK_CHAIN
    b.ne    .Ledd_fail
    add     x0, sp, #48
    mov     x1, #FDG_IN_PROGRESS
    mov     x2, #1                          /* tee_present */
    mov     x3, #0                          /* zk_present */
    mov     x4, #2                          /* max_proof_retries */
    bl      SYM(mako_cdrv_apply_chain)
    cmp     x0, #DACT_REPROVE
    b.ne    .Ledd_fail
    add     x0, sp, #48
    mov     x1, #1                          /* reprove started ok */
    add     x2, x19, #12
    mov     x3, #2
    bl      SYM(mako_cdrv_apply_reprove_started)
    cmp     x0, #DACT_IDLE
    b.ne    .Ledd_fail
.Ledd_prove_ok:
    add     x0, sp, #48
    mov     x1, #1                          /* prover ready */
    bl      SYM(mako_cdrv_apply_prover)
    cmp     x0, #DACT_CHECK_CHAIN
    b.ne    .Ledd_fail
    add     x0, sp, #48
    mov     x1, #FDG_IN_PROGRESS
    mov     x2, #1
    mov     x3, #0
    mov     x4, #2
    bl      SYM(mako_cdrv_apply_chain)
    cmp     x0, #DACT_SUBMIT
    b.ne    .Ledd_fail
    add     x0, sp, #48
    mov     x1, #DREV_NONE
    mov     x2, #2
    bl      SYM(mako_cdrv_apply_submit)
    cmp     x0, #DACT_DROP
    b.ne    .Ledd_fail
    str     x20, [x21]
    mov     x0, #MAKO_OK
    b       .Ledd_ret
.Ledd_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Ledd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_e2e_drive_dispute

/* i64 mako_sim_e2e_finalize_bonds(MakoBondLedger *l, u64 idx0, i64 idx1, u64 status,
 *                                 u64 l1_ts) -> 0 / ERR.
 * Checks DelayedWETH maturity (86400s), settles idx0 (and idx1 if >= 0), and audits ETH. */
FN_BEGIN mako_sim_e2e_finalize_bonds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..55]=rec, [56..63]=amt */
    mov     x19, x0                         /* ledger */
    mov     x20, x1                         /* idx0 */
    mov     x21, x2                         /* idx1 (<0 means none) */
    mov     x22, x4                         /* l1_ts */
    movz    x5, #0x5180
    movk    x5, #0x0001, lsl #16            /* weth_delay = 86400s */
    mov     x0, x3                          /* game_status */
    mov     x1, #1                          /* is_claim_addr */
    mov     x2, #1000                       /* credit > 0 */
    mov     x3, x22                         /* unlock_ts */
    add     x4, x22, x5                     /* now = unlock_ts + weth_delay */
    mov     x6, #1                          /* can_resolve */
    bl      SYM(mako_cdrv_bond_classify)
    cmp     x0, #BCLAIM_WITHDRAW
    b.ne    .Lefb_err
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lefb_err
    cmp     x21, #0
    b.lt    .Lefb_aud
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lefb_err
.Lefb_aud:
    mov     x0, x19
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Lefb_err
    mov     x0, #MAKO_OK
    b       .Lefb_ret
.Lefb_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lefb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_e2e_finalize_bonds

/* i64 mako_sim_e2e_settle_game(MakoScanGame *game, const u8 *honest_root, MakoBondLedger *l,
 *                              u64 l1_ts, u64 rnd, u64 *out_zk_fb) -> 1 | 2 | ERR. */
FN_BEGIN mako_sim_e2e_settle_game
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [80..87]=cat */
    mov     x19, x0                         /* game */
    mov     x20, x1                         /* honest_root */
    mov     x21, x2                         /* ledger */
    mov     x22, x3                         /* l1_ts */
    mov     x23, x4                         /* rnd */
    mov     x24, x5                         /* out_zk_fb */
    mov     x0, x21
    mov     x1, #1                          /* proposer id = 1 */
    mov     x2, #1000                       /* bond amount */
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lesg_err
    mov     x25, x0                         /* prop_idx */
    mov     x0, x19
    mov     x1, #42                         /* expected game_type */
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_scan_decide_action)
    cbnz    x0, .Lesg_fraud
    mov     x0, x21
    mov     x1, x25
    mov     x2, #-1
    mov     x3, #FDG_DEFENDER_WINS
    mov     x4, x22
    bl      SYM(mako_sim_e2e_finalize_bonds)
    cbnz    x0, .Lesg_err
    str     xzr, [x24]
    mov     x7, #FDG_DEFENDER_WINS
    str     x7, [x19, #SGAM_STATUS]
    mov     x0, #1
    b       .Lesg_ret
.Lesg_fraud:
    mov     x0, x21
    mov     x1, #2                          /* challenger id = 2 */
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    cmp     x0, #0
    b.lt    .Lesg_err
    mov     x26, x0                         /* chal_idx */
    ldr     x0, [x19, #SGAM_L2_BLOCK]
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_sim_e2e_drive_dispute)
    cbnz    x0, .Lesg_err
    mov     x0, x21
    mov     x1, x25
    mov     x2, #2                          /* slash proposer bond -> challenger */
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Lesg_err
    mov     x0, x21
    mov     x1, x25
    mov     x2, x26
    mov     x3, #FDG_CHALLENGER_WINS
    mov     x4, x22
    bl      SYM(mako_sim_e2e_finalize_bonds)
    cbnz    x0, .Lesg_err
    mov     x7, #FDG_CHALLENGER_WINS
    str     x7, [x19, #SGAM_STATUS]
    mov     x0, #2
    b       .Lesg_ret
.Lesg_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lesg_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_sim_e2e_settle_game

/* i64 mako_sim_e2e_commit_epoch(MakoE2eState *st, const MakoL1BlockRef *l1_cur, u64 next_l2,
 *                               u64 root0, u64 reorg, u64 prop_kind, u64 settle_rc,
 *                               u64 zk_fb) -> 0 / MAKO_ERR_CRYPTO.
 * Leaf safety-invariant verifier and state committer: Byzantine proposal MUST settle as 2,
 * never advances anchor_l2; honest proposal advances anchor_l2 monotonically. */
FN_BEGIN mako_sim_e2e_commit_epoch
    cmp     x5, #2                          /* prop_kind == 2 (Byzantine)? */
    b.ne    .Lece_honest
    cmp     x6, #2                          /* MUST be caught & slashed */
    b.ne    .Lece_bad_final
    ldp     x8, x9, [x0, #E2E_PROP_BAD]     /* prop_bad, zk_fb */
    add     x8, x8, #1
    add     x9, x9, x7
    stp     x8, x9, [x0, #E2E_PROP_BAD]
    b       .Lece_commit
.Lece_honest:
    cmp     x5, #1
    b.ne    .Lece_bad_final
    cmp     x6, #1
    b.ne    .Lece_bad_final
    ldr     x8, [x0, #E2E_ANCHOR_L2]
    cmp     x2, x8
    csel    x8, x2, x8, hi                  /* monotonic anchor_l2 */
    str     x8, [x0, #E2E_ANCHOR_L2]
    ldr     x9, [x0, #E2E_PROP_OK]
    add     x9, x9, #1
    str     x9, [x0, #E2E_PROP_OK]
.Lece_commit:
    ldp     x8, x9, [x1, #L1REF_NUMBER]     /* l1_num, l1_ts */
    stp     x8, x9, [x0, #E2E_L1_BLOCK]
    str     x2, [x0, #E2E_L2_SAFE]
    ldp     x10, x11, [x0, #E2E_EPOCHS]     /* epochs, reorgs */
    add     x10, x10, #1
    add     x11, x11, x4
    stp     x10, x11, [x0, #E2E_EPOCHS]
    ldr     x12, [x0, #E2E_SETTLED]
    add     x12, x12, #1
    str     x12, [x0, #E2E_SETTLED]
    ldr     x13, [x0, #E2E_DIGEST]
    eor     x13, x13, x3
    add     x13, x13, x10
    str     x13, [x0, #E2E_DIGEST]
    mov     x0, #MAKO_OK
    ret
.Lece_bad_final:
    ldr     x8, [x0, #E2E_BAD_FINAL]
    add     x8, x8, #1
    str     x8, [x0, #E2E_BAD_FINAL]
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_sim_e2e_commit_epoch

/* i64 mako_sim_e2e_run_epoch(MakoE2eState *st, u64 *prng, MakoL1BlockRef *l1_cur,
 *                            MakoPipelineCursor *pcur) -> 0 / ERR.
 * Executes one complete L1->Derive->Exec->Propose->Challenge->Settle epoch with safety check. */
FN_BEGIN mako_sim_e2e_run_epoch
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [80..111]=honest_root(32B), [112..239]=game(128B), [240..287]=ledger(48B),
     * [288..415]=entries[4](128B), [416..423]=reorg_flg, [424..431]=zk_fb */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* prng */
    mov     x21, x2                         /* l1_cur */
    mov     x22, x3                         /* pcur */
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x23, x0                         /* rnd */
    mov     x0, x21
    mov     x1, x23
    add     x2, sp, #416
    bl      SYM(mako_sim_e2e_l1_step)
    cbnz    x0, .Lere_ret
    ldr     x24, [x19, #E2E_L2_SAFE]        /* start_l2 */
    add     x25, x24, #4                    /* next_l2 */
    mov     x0, x22
    ldp     x1, x2, [x21, #L1REF_NUMBER]    /* l1_num, l1_ts */
    mov     x3, x25
    mov     x4, x23
    add     x5, sp, #80
    bl      SYM(mako_sim_e2e_derive_exec)
    cbnz    x0, .Lere_ret
    mov     x0, x24
    mov     x1, x25
    add     x2, sp, #80
    mov     x3, x23
    ldr     x4, [x21, #L1REF_TIMESTAMP]
    add     x5, sp, #112
    bl      SYM(mako_sim_e2e_build_proposal)
    cmp     x0, #1
    b.lt    .Lere_inv
    mov     x26, x0                         /* prop_kind: 1=honest, 2=Byzantine */
    add     x0, sp, #240
    add     x1, sp, #288
    mov     x2, #4
    bl      SYM(mako_fdg_bond_init)
    add     x0, sp, #112
    add     x1, sp, #80
    add     x2, sp, #240
    ldr     x3, [x21, #L1REF_TIMESTAMP]
    lsr     x4, x23, #3
    add     x5, sp, #424
    bl      SYM(mako_sim_e2e_settle_game)
    cmp     x0, #1
    b.lt    .Lere_inv
    mov     x6, x0                          /* settle_rc */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x25
    ldr     x3, [sp, #80]                   /* root0 */
    ldr     x4, [sp, #416]                  /* reorg */
    mov     x5, x26                         /* prop_kind */
    ldr     x7, [sp, #424]                  /* zk_fb */
    bl      SYM(mako_sim_e2e_commit_epoch)
    b       .Lere_ret
.Lere_inv:
    mov     x0, #MAKO_ERR_CRYPTO
.Lere_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_sim_e2e_run_epoch

/* i64 mako_sim_e2e_run_seed(u64 seed, u64 epochs, u64 *out_digest) -> 0 / ERR.
 * Runs a full seeded multi-epoch Base L2 fault-proof simulation (epochs clamped <= 64). */
FN_BEGIN mako_sim_e2e_run_seed
    sub     sp, sp, #656
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..191]=st(128B), [192..223]=prng(32B), [224..351]=l1_cur(128B),
     * [352..399]=pcur(48B), [400..655]=tips[4](256B) */
    mov     x19, x0                         /* seed */
    mov     x3, #64
    cmp     x1, x3
    csel    x20, x1, x3, ls                 /* remaining epochs */
    mov     x21, x2                         /* out_digest */
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_sim_e2e_init)
    add     x0, sp, #192
    mov     x1, x19
    bl      SYM(mako_prng_seed)
    /* Seed genesis L1 ref at [sp,#224]. */
    add     x0, sp, #224
    mov     x1, #L1REF_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #1000
    movz    x5, #0xf100
    movk    x5, #0x6553, lsl #16            /* 1700000000 */
    str     x19, [sp, #224 + L1REF_HASH]
    stp     x4, x5, [sp, #224 + L1REF_NUMBER]
    mov     x6, #6
    str     x6, [sp, #224 + L1REF_MAX_BLOBS]
    add     x0, sp, #352
    add     x1, sp, #400
    mov     x2, #4
    bl      SYM(mako_pcur_init)
    cbnz    x0, .Lers_ret
.Lers_loop:
    cbz     x20, .Lers_done
    sub     x20, x20, #1
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #224
    add     x3, sp, #352
    bl      SYM(mako_sim_e2e_run_epoch)
    cbnz    x0, .Lers_ret
    b       .Lers_loop
.Lers_done:
    ldr     x4, [sp, #64 + E2E_BAD_FINAL]
    cbnz    x4, .Lers_bad
    ldr     x5, [sp, #64 + E2E_DIGEST]
    str     x5, [x21]
    mov     x0, #MAKO_OK
    b       .Lers_ret
.Lers_bad:
    mov     x0, #MAKO_ERR_CRYPTO
.Lers_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #656
    ret
FN_END mako_sim_e2e_run_seed

/* i64 mako_sim_e2e_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_e2e_swarm
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cur_dig */
    mov     x19, x0                         /* cur_seed */
    mov     x3, #1024
    cmp     x1, x3
    csel    x20, x1, x3, ls                 /* remaining count */
    mov     x21, x2                         /* out_xor_digest */
    mov     x22, #0                         /* xor_acc */
.Lesw_loop:
    cbz     x20, .Lesw_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #8                          /* 8 full L1->L2->Dispute epochs per seed */
    add     x2, sp, #48
    bl      SYM(mako_sim_e2e_run_seed)
    cbnz    x0, .Lesw_ret
    ldr     x1, [sp, #48]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lesw_loop
.Lesw_ok:
    str     x22, [x21]
    mov     x0, #MAKO_OK
.Lesw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_e2e_swarm
