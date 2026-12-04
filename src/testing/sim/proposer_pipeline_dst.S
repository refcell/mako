/* End-to-end multi-interval Proposer Dispatcher -> Collector -> L1 Anchor-Lag ->
 * Challenger ProofAdapter + DelayedWETH batch-claim Deterministic Simulation Testing (DST). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "../../proof/host/host_defs.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* 1. void mako_sim_pipe_init(MakoPipeDstState *st, u64 seed). */
FN_BEGIN mako_sim_pipe_init
    stp     x1, xzr, [x0, #PIPED_SEED]
    stp     xzr, xzr, [x0, #PIPED_DISPATCHED]
    stp     xzr, xzr, [x0, #PIPED_LAG_PAUSED]
    stp     xzr, xzr, [x0, #PIPED_BONDS_RESOLVED]
    stp     xzr, xzr, [x0, #PIPED_BONDS_WITHDRAWN]
    stp     xzr, xzr, [x0, #PIPED_SKIPPED_COUNT]
    movz    x2, #0x79b9
    movk    x2, #0x9e37, lsl #16
    movk    x2, #0x5045, lsl #32
    movk    x2, #0x5049, lsl #48
    eor     x2, x2, x1
    stp     x2, xzr, [x0, #PIPED_DIGEST]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_sim_pipe_init

/* 2. void mako_sim_pipe_mix(MakoPipeDstState *st, u64 v1, u64 v2). */
FN_BEGIN mako_sim_pipe_mix
    ldr     x3, [x0, #PIPED_DIGEST]
    eor     x3, x3, x1
    ror     x3, x3, #19
    add     x3, x3, x2
    eor     x3, x3, x3, lsr #13
    str     x3, [x0, #PIPED_DIGEST]
    ret
FN_END mako_sim_pipe_mix

/* 3. void mako_sim_pipe_seed_root(u8 out32[32], u64 seed, u64 blk). */
FN_BEGIN mako_sim_pipe_seed_root
    orr     x3, x1, #1
    eor     x4, x2, x3
    add     x5, x2, #0x55
    add     x6, x1, #0xAA
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    ret
FN_END mako_sim_pipe_seed_root

/* 4. void mako_sim_pipe_seed_addr(u8 out20[20], u64 tag). */
FN_BEGIN mako_sim_pipe_seed_addr
    orr     x2, x1, #1
    movz    x3, #0xa5a5
    eor     x3, x1, x3
    stp     x2, x3, [x0, #0]
    add     w4, w1, #3
    str     w4, [x0, #16]
    ret
FN_END mako_sim_pipe_seed_addr

/* 5. i64 mako_sim_pipe_check_create_cd(u64 target_blk, u64 seed, u64 round_idx,
 *                                      u64 *out_cd_len) -> MAKO_OK / ERR.
 * Exercises live CWIA DGF extra_data + createWithInitData ABI encoding. */
FN_BEGIN mako_sim_pipe_check_create_cd
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=cnt_out, [56]=elen_out, [64..95]=root, [96..127]=parent,
     * [128..159]=init_d, [160..287]=extra(128B), [288..671]=calldata(384B) */
    mov     x19, x0                 /* target_blk */
    mov     x20, x1                 /* seed */
    mov     x21, x2                 /* round_idx */
    mov     x22, x3                 /* out_cd_len */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_sim_pipe_seed_root)
    add     x0, sp, #96
    add     x1, x21, #10
    bl      SYM(mako_sim_pipe_seed_addr)
    add     x0, sp, #128
    mov     x1, x20
    add     x2, x21, #7
    bl      SYM(mako_sim_pipe_seed_root)
    mov     x0, #100
    mov     x1, #100
    add     x2, sp, #48
    bl      SYM(mako_dgf_game_lookup_count)
    cbnz    x0, .Lccd_fail
    ldr     x1, [sp, #48]
    cmp     x1, #1
    b.ne    .Lccd_fail
    add     x0, sp, #160            /* extra */
    mov     x1, #128
    mov     x2, x19                 /* target_blk */
    add     x3, sp, #96             /* parent_addr */
    add     x4, sp, #64             /* inter_roots (1 root) */
    mov     x5, #1
    add     x6, sp, #56             /* &elen */
    bl      SYM(mako_dgf_encode_extra_data)
    cbnz    x0, .Lccd_fail
    ldr     x5, [sp, #56]
    cmp     x5, #84                 /* 52 + 32*1 */
    b.ne    .Lccd_fail
    add     x0, sp, #288            /* calldata */
    mov     x1, #384
    mov     x2, #9                  /* game_type */
    add     x3, sp, #64             /* root_claim */
    add     x4, sp, #160            /* extra */
    mov     x5, #84
    add     x6, sp, #128            /* init_data */
    mov     x7, #4
    bl      SYM(mako_dgf_encode_create_calldata)
    cmp     x0, #228
    b.lt    .Lccd_fail
    str     x0, [x22]
    mov     x0, #MAKO_OK
    b       .Lccd_ret
.Lccd_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lccd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
FN_END mako_sim_pipe_check_create_cd

/* 6. i64 mako_sim_pipe_step_dispatch(MakoPipeDstState *st, MakoPropWindow *win,
 *                                    u64 target_blk, u64 finalized_l2,
 *                                    u64 l1_drift, u64 round_idx) -> MAKO_OK / ERR.
 * Runs L1 head guard, anchor-lag/window gate, dispatcher classifier, and CWIA calldata. */
FN_BEGIN mako_sim_pipe_step_dispatch
    sub     sp, sp, #144
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64]=cd_len, [80..111]=h1, [112..143]=h2 */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* win */
    mov     x21, x2                 /* target_blk */
    mov     x22, x3                 /* finalized_l2 */
    mov     x23, x4                 /* l1_drift */
    mov     x24, x5                 /* round_idx */
    ldr     x1, [x19, #PIPED_SEED]
    add     x0, sp, #80
    mov     x2, x24
    bl      SYM(mako_sim_pipe_seed_root)
    ldr     x1, [x19, #PIPED_SEED]
    add     x0, sp, #112
    add     x2, x24, x23            /* differs when l1_drift != 0 */
    bl      SYM(mako_sim_pipe_seed_root)
    mov     x0, x21                 /* target_blk */
    mov     x1, x22                 /* finalized_l2 */
    mov     x2, #10                 /* origin_l1 */
    mov     x3, #20                 /* fin_l1 */
    add     x4, x3, x23             /* rpc_l1 */
    add     x5, sp, #80             /* fin_l1_hash */
    add     x6, sp, #112            /* rpc_l1_hash */
    bl      SYM(mako_disp_select_l1_head)
    cbnz    x23, .Lsdp_drift
    cbnz    x0, .Lsdp_fail
    mov     x0, x20                 /* win */
    mov     x1, x21                 /* target_blk */
    mov     x2, x22                 /* finalized_l2 */
    bl      SYM(mako_pwin_try_dispatch)
    cmn     x0, #14                 /* MAKO_ERR_FULL => lag pause */
    b.eq    .Lsdp_pause
    cbnz    x0, .Lsdp_fail
    mov     x0, #PSRV_OUT_CREATED
    mov     x1, #PSRV_ST_QUEUED
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_disp_classify_outcome)
    cmp     x0, #DISP_ACT_ACCEPT
    b.ne    .Lsdp_fail
    mov     x0, x21
    ldr     x1, [x19, #PIPED_SEED]
    mov     x2, x24
    add     x3, sp, #64
    bl      SYM(mako_sim_pipe_check_create_cd)
    cbnz    x0, .Lsdp_fail
    ldr     x1, [x19, #PIPED_DISPATCHED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_DISPATCHED]
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #64]
    bl      SYM(mako_sim_pipe_mix)
    mov     x0, #MAKO_OK
    b       .Lsdp_ret
.Lsdp_drift:
    cbz     x0, .Lsdp_fail          /* drift MUST fail closed */
.Lsdp_pause:
    ldr     x1, [x19, #PIPED_LAG_PAUSED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_LAG_PAUSED]
    mov     x0, #MAKO_OK
    b       .Lsdp_ret
.Lsdp_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lsdp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #144
    ret
FN_END mako_sim_pipe_step_dispatch

/* 7. i64 mako_sim_pipe_step_collect(MakoPipeDstState *st, MakoPropWindow *win,
 *                                   u64 target_blk, u64 fault_kind) -> MAKO_OK / ERR.
 * Drives collector poll/submit classifiers and MakoPropWindow without skipping intervals. */
FN_BEGIN mako_sim_pipe_step_collect
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* win */
    mov     x21, x2                 /* target_blk */
    mov     x22, x3                 /* fault_kind */
    cmp     x22, #1
    b.eq    .Lsco_purge
    cmp     x22, #2
    b.eq    .Lsco_reprove
    mov     x0, #0
    mov     x1, #PSRV_ST_SUCCEEDED
    mov     x2, #1
    mov     x3, #1
    mov     x4, #1
    bl      SYM(mako_col_classify_poll)
    cmp     x0, #COL_POLL_READY
    b.ne    .Lsco_fail
    mov     x0, #0
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_col_classify_submit)
    cmp     x0, #COL_SUB_ADVANCE
    b.ne    .Lsco_fail
    /* SAFETY: strictly contiguous next interval (no skipped checkpoints). */
    ldr     x1, [x19, #PIPED_LAST_CHECKPOINT]
    add     x2, x1, #PIPED_INTERVAL_STEP
    cmp     x21, x2
    b.ne    .Lsco_skip_err
    mov     x0, x20                 /* win */
    mov     x1, x21                 /* target_blk */
    mov     x2, #COL_SUB_ADVANCE
    mov     x3, x21                 /* new_anchor_l2 */
    bl      SYM(mako_pwin_apply_collect)
    cbnz    x0, .Lsco_fail
    str     x21, [x19, #PIPED_LAST_CHECKPOINT]
    ldr     x1, [x19, #PIPED_COLLECTED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_COLLECTED]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #COL_SUB_ADVANCE
    bl      SYM(mako_sim_pipe_mix)
    mov     x0, #MAKO_OK
    b       .Lsco_ret
.Lsco_purge:
.Lsco_reprove:
    cmp     x22, #1
    mov     x4, #SUBM_REV_INVALID_SIGNER
    mov     x5, #SUBM_REV_L1_ORIGIN_OLD
    csel    x3, x4, x5, eq
    mov     x0, #0
    mov     x1, #0
    mov     x2, #MAKO_ERR_CRYPTO
    bl      SYM(mako_col_classify_submit)
    cmp     x22, #1
    mov     x4, #COL_SUB_RESTART_DEL_SIGNER
    mov     x5, #COL_SUB_RESTART_KEEP
    csel    x2, x4, x5, eq
    cmp     x0, x2
    b.ne    .Lsco_fail
    mov     x0, x20
    mov     x1, x21
    ldr     x3, [x19, #PIPED_LAST_CHECKPOINT]
    bl      SYM(mako_pwin_apply_collect)
    cbnz    x0, .Lsco_fail
.Lsco_paused:
    ldr     x1, [x19, #PIPED_LAG_PAUSED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_LAG_PAUSED]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sim_pipe_mix)
    mov     x0, #MAKO_OK
    b       .Lsco_ret
.Lsco_skip_err:
    ldr     x1, [x19, #PIPED_SKIPPED_COUNT]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_SKIPPED_COUNT]
.Lsco_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lsco_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_pipe_step_collect

/* 8. i64 mako_sim_pipe_step_challenge(MakoPipeDstState *st, u64 round_idx,
 *                                     u64 is_byz, u64 tx_transient) -> MAKO_OK / ERR.
 * Exercises Challenger ProofAdapter session ID, SP1 PLONK seal, TEE-only-nullify guard,
 * ZK challenge() calldata, and fee-bump submitter step. */
FN_BEGIN mako_sim_pipe_step_challenge
    cbz     x2, .Lsch_noop
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=out_drev, [64..95]=sid, [96..127]=game_addr, [128..159]=vkey/root,
     * [160..191]=raw_proof, [192..255]=zk_env, [256..319]=tx, [320..639]=calldata(320B) */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x3                 /* tx_transient */
    add     x0, sp, #96
    add     x1, x20, #30
    bl      SYM(mako_sim_pipe_seed_addr)
    add     x0, sp, #128
    ldr     x1, [x19, #PIPED_SEED]
    mov     x2, x20
    bl      SYM(mako_sim_pipe_seed_root)
    add     x0, sp, #160
    ldr     x1, [x19, #PIPED_SEED]
    add     x2, x20, #99
    bl      SYM(mako_sim_pipe_seed_root)
    add     x0, sp, #64             /* sid */
    mov     x1, #DSRC_ZK
    add     x2, sp, #96             /* game_addr */
    mov     x3, #2                  /* invalid_index */
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lsch_fail
    add     x0, sp, #192            /* zk_env */
    mov     x1, #64
    mov     x2, #CADP_PROOF_ZK_PLONK
    mov     x3, #ZKW_SP1_PLONK_VARIANT
    add     x4, sp, #128            /* vkey4 */
    add     x5, sp, #160            /* raw_proof (16B) */
    mov     x6, #16
    mov     x7, #0
    bl      SYM(mako_cadp_encode_zk_dispute)
    cmp     x0, #21                 /* 1 + 4 + 16 */
    b.ne    .Lsch_fail
    /* SECURITY: TEE source MUST be rejected for DINT_CHALLENGE. */
    add     x0, sp, #320
    mov     x1, #320
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_CHALLENGE
    add     x4, sp, #192
    mov     x5, #21
    mov     x6, #2
    add     x7, sp, #128
    bl      SYM(mako_cadp_build_dispute_call)
    cmn     x0, #1
    b.ne    .Lsch_fail
    /* Valid ZK challenge() calldata. */
    add     x0, sp, #320
    mov     x1, #320
    mov     x2, #DSRC_ZK
    mov     x3, #DINT_CHALLENGE
    add     x4, sp, #192
    mov     x5, #21
    mov     x6, #2
    add     x7, sp, #128
    bl      SYM(mako_cadp_build_dispute_call)
    cmp     x0, #100
    b.lt    .Lsch_fail
    mov     x22, x0                 /* cd_len */
    mov     x0, x21
    bl      SYM(mako_sim_pipe_check_tx_submit)
    cbnz    x0, .Lsch_fail
    ldr     x1, [x19, #PIPED_DISPUTES_WON]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_DISPUTES_WON]
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x22
    bl      SYM(mako_sim_pipe_mix)
    mov     x0, #MAKO_OK
    b       .Lsch_ret
.Lsch_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lsch_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
.Lsch_noop:
    mov     x0, #MAKO_OK
    ret
FN_END mako_sim_pipe_step_challenge

/* 8b. i64 mako_sim_pipe_check_tx_submit(u64 tx_transient) -> MAKO_OK / ERR.
 * Exercises ChallengeSubmitter fee-bump retry and confirmation lifecycle. */
FN_BEGIN mako_sim_pipe_check_tx_submit
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [24]=out_drev, [32..95]=tx(64B) */
    mov     x19, x0
    add     x0, sp, #32
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    mov     x1, #4
    str     x1, [x0, #ZKT_MAX_RESUBMITS]
    mov     x1, #1000
    str     x1, [x0, #ZKT_MAX_FEE]
    mov     x1, #100
    str     x1, [x0, #ZKT_PRIO_FEE]
    cbz     x19, .Lcts_conf
    mov     x1, #100
    mov     x2, #0
    mov     x3, #1                  /* transient txmgr_err */
    mov     x4, #0
    mov     x5, #125
    mov     x6, #10000
    add     x7, sp, #24
    bl      SYM(mako_cadp_submit_step)
    cmp     x0, #SUBM_ACT_RETRY
    b.ne    .Lcts_fail
.Lcts_conf:
    add     x0, sp, #32
    mov     x1, #105
    mov     x2, #1                  /* receipt_ok */
    mov     x3, #0
    mov     x4, #0
    mov     x5, #125
    mov     x6, #10000
    add     x7, sp, #24
    bl      SYM(mako_cadp_submit_step)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Lcts_fail
    ldr     x1, [sp, #24]
    cbnz    x1, .Lcts_fail
    mov     x0, #MAKO_OK
    b       .Lcts_ret
.Lcts_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lcts_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_pipe_check_tx_submit

/* 9. void mako_sim_pipe_fill_bond_games(MakoBondGameState *games,
 *        const u8 claim_addr[20], u64 now_s, u64 delay_s).
 * Populates 3 games (384B): [0]=RESOLVE, [1]=UNLOCK, [2]=WITHDRAW. */
FN_BEGIN mako_sim_pipe_fill_bond_games
    ldr     x4, [x1, #0]
    ldr     x5, [x1, #8]
    ldr     w6, [x1, #16]
    mov     x7, #1
    mov     x8, #1000               /* bond_wei = 1000 */
    /* game[0]: unresolved, game_over=1, zk_prover=claim_addr -> BCLAIM_RESOLVE */
    stp     xzr, xzr, [x0, #0]
    stp     xzr, x7,  [x0, #16]     /* game_index = 1 */
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]     /* resolved_at = 0 */
    stp     x4,  x5,  [x0, #64]     /* zk_prover[0..15] */
    str     w6,       [x0, #80]     /* zk_prover[16..19] */
    str     wzr,      [x0, #84]
    stp     x7,  xzr, [x0, #88]     /* game_over=1, unlocked=0 */
    stp     xzr, xzr, [x0, #104]    /* claimed=0, unlock_ts=0 */
    str     x8,       [x0, #120]    /* bond_wei=1000 */
    /* game[1]: resolved, unlocked=0, bond_recipient=claim_addr -> BCLAIM_UNLOCK */
    add     x9, x0, #128
    mov     x10, #2
    stp     xzr, xzr, [x9, #0]
    stp     xzr, x10, [x9, #16]
    stp     x4,  x5,  [x9, #32]     /* bond_recipient[0..15] */
    str     w6,       [x9, #48]     /* bond_recipient[16..19] */
    str     wzr,      [x9, #52]
    str     x7,       [x9, #56]     /* resolved_at = 1 */
    stp     xzr, xzr, [x9, #64]
    stp     xzr, xzr, [x9, #80]
    stp     xzr, xzr, [x9, #96]     /* unlocked=0, claimed=0 */
    stp     xzr, x8,  [x9, #112]    /* unlock_ts=0, bond_wei=1000 */
    /* game[2]: resolved, unlocked=1, unlock_ts=now_s-delay_s -> BCLAIM_WITHDRAW */
    add     x9, x0, #256
    mov     x10, #3
    cmp     x2, x3
    sub     x11, x2, x3
    csel    x11, x11, xzr, hs       /* saturating now_s - delay_s */
    stp     xzr, xzr, [x9, #0]
    stp     xzr, x10, [x9, #16]
    stp     x4,  x5,  [x9, #32]
    str     w6,       [x9, #48]
    str     wzr,      [x9, #52]
    str     x7,       [x9, #56]     /* resolved_at = 1 */
    stp     xzr, xzr, [x9, #64]
    stp     xzr, xzr, [x9, #80]
    stp     x7,  xzr, [x9, #96]     /* unlocked=1, claimed=0 */
    stp     x11, x8,  [x9, #112]    /* unlock_ts, bond_wei=1000 */
    ret
FN_END mako_sim_pipe_fill_bond_games

/* 10. i64 mako_sim_pipe_step_bonds(MakoPipeDstState *st, u64 round_idx,
 *                                  u64 now_s) -> MAKO_OK / ERR.
 * Plans DelayedWETH batch claims, builds resolve()/claimCredit() calldata, and
 * verifies 100% ETH bond conservation via mako_fdg_bond_* ledger audit. */
FN_BEGIN mako_sim_pipe_step_bonds
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=out_recip, [56]=out_amt, [64..79]=call4, [80..111]=claim_addr(32B),
     * [112..159]=ledger(48B), [160..223]=entries[2](64B),
     * [224..607]=games[3](384B), [608..863]=plan[4](256B) */
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* round_idx */
    mov     x21, x2                 /* now_s */
    add     x0, sp, #80
    add     x1, x20, #77
    bl      SYM(mako_sim_pipe_seed_addr)
    add     x0, sp, #224
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, #600                /* weth_delay = 600s */
    bl      SYM(mako_sim_pipe_fill_bond_games)
    add     x0, sp, #224            /* games */
    mov     x1, #3                  /* game_count */
    add     x2, sp, #80             /* claim_addrs */
    mov     x3, #1                  /* addr_count */
    mov     x4, x21                 /* now_s */
    mov     x5, #600                /* weth_delay */
    add     x6, sp, #608            /* out_items */
    mov     x7, #4                  /* out_cap */
    bl      SYM(mako_cadp_plan_bond_batch)
    cmp     x0, #3
    b.ne    .Lsbo_leak
    ldr     x1, [sp, #608 + BPLN_ACTION]
    cmp     x1, #BCLAIM_RESOLVE
    b.ne    .Lsbo_leak
    ldr     x1, [sp, #672 + BPLN_ACTION]
    cmp     x1, #BCLAIM_UNLOCK
    b.ne    .Lsbo_leak
    ldr     x1, [sp, #736 + BPLN_ACTION]
    cmp     x1, #BCLAIM_WITHDRAW
    b.ne    .Lsbo_leak
    add     x0, sp, #64
    mov     x1, #16
    mov     x2, #BCLAIM_RESOLVE
    bl      SYM(mako_cadp_encode_bond_call)
    cmp     x0, #4
    b.ne    .Lsbo_leak
    add     x0, sp, #64
    mov     x1, #16
    mov     x2, #BCLAIM_WITHDRAW
    bl      SYM(mako_cadp_encode_bond_call)
    cmp     x0, #4
    b.ne    .Lsbo_leak
    bl      SYM(mako_sim_pipe_check_bond_ledger)
    cbnz    x0, .Lsbo_leak
    ldr     x1, [x19, #PIPED_BONDS_RESOLVED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_BONDS_RESOLVED]
    ldr     x1, [x19, #PIPED_BONDS_UNLOCKED]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_BONDS_UNLOCKED]
    ldr     x1, [x19, #PIPED_BONDS_WITHDRAWN]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_BONDS_WITHDRAWN]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1000
    bl      SYM(mako_sim_pipe_mix)
    mov     x0, #MAKO_OK
    b       .Lsbo_ret
.Lsbo_leak:
    ldr     x1, [x19, #PIPED_BOND_LEAK]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_BOND_LEAK]
    mov     x0, #MAKO_ERR_CRYPTO
.Lsbo_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_sim_pipe_step_bonds

/* 10b. i64 mako_sim_pipe_check_bond_ledger(void) -> MAKO_OK / MAKO_ERR_CRYPTO.
 * Verifies 100% ETH conservation across deposit -> slash -> settle -> audit. */
FN_BEGIN mako_sim_pipe_check_bond_ledger
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* [16]=out_recip, [24]=out_amt, [32..79]=ledger(48B), [80..143]=entries[2](64B) */
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #2
    bl      SYM(mako_fdg_bond_init)
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    cbnz    x0, .Lcbl_leak
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #2
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Lcbl_leak
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lcbl_leak
    ldr     x1, [sp, #24]
    cmp     x1, #1000
    b.ne    .Lcbl_leak
    add     x0, sp, #32
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Lcbl_leak
    mov     x0, #MAKO_OK
    b       .Lcbl_ret
.Lcbl_leak:
    mov     x0, #MAKO_ERR_CRYPTO
.Lcbl_ret:
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_sim_pipe_check_bond_ledger

/* 11. i64 mako_sim_pipe_round(MakoPipeDstState *st, MakoPropWindow *win,
 *                             u64 round_idx, u64 fault_word) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_pipe_round
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* st */
    mov     x20, x1                 /* win */
    mov     x21, x2                 /* round_idx */
    mov     x22, x3                 /* fault_word */
    ldr     x23, [x19, #PIPED_LAST_CHECKPOINT]
    add     x23, x23, #PIPED_INTERVAL_STEP /* target_blk */
    ldr     x24, [x19, #PIPED_DISPATCHED]
    /* l1_drift = ((fault_word & 7) == 0) ? 1 : 0 */
    and     x4, x22, #7
    cmp     x4, #0
    cset    x4, eq
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23                 /* target_blk */
    add     x3, x23, #200           /* finalized_l2 >= target_blk */
    mov     x5, x21
    bl      SYM(mako_sim_pipe_step_dispatch)
    cbnz    x0, .Lspr_ret
    /* Only collect if dispatch actually advanced. */
    ldr     x1, [x19, #PIPED_DISPATCHED]
    cmp     x1, x24
    b.eq    .Lspr_chal
    lsr     x3, x22, #3
    and     x3, x3, #3              /* fault_kind: 0/3=ok, 1=purge, 2=reprove */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sim_pipe_step_collect)
    cbnz    x0, .Lspr_ret
.Lspr_chal:
    lsr     x2, x22, #5
    and     x2, x2, #3
    cmp     x2, #0
    cset    x2, eq                  /* is_byz (25%) */
    lsr     x3, x22, #7
    and     x3, x3, #1              /* tx_transient (50%) */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_sim_pipe_step_challenge)
    cbnz    x0, .Lspr_ret
    tbz     x22, #8, .Lspr_bonds
    b       .Lspr_done
.Lspr_bonds:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #10000
    add     x2, x2, x21, lsl #4     /* now_s >= 10000 > delay(600) */
    bl      SYM(mako_sim_pipe_step_bonds)
    cbnz    x0, .Lspr_ret
.Lspr_done:
    ldr     x1, [x19, #PIPED_ROUNDS]
    add     x1, x1, #1
    str     x1, [x19, #PIPED_ROUNDS]
    mov     x0, #MAKO_OK
.Lspr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_pipe_round

/* 12. i64 mako_sim_pipeline_run(u64 seed, u64 rounds,
 *                               MakoPipeDstState *out_st) -> MAKO_OK / ERR.
 * Safety theorem: MAKO_OK => out_st->skipped_count == 0 && out_st->bond_leak == 0. */
FN_BEGIN mako_sim_pipeline_run
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..95]=prng(32B), [96..159]=win(64B) */
    mov     x19, x2                 /* out_st */
    cmp     x1, #1
    mov     x3, #1
    csel    x1, x3, x1, lo
    cmp     x1, #64
    mov     x3, #64
    csel    x20, x3, x1, hi         /* clamped rounds in [1, 64] */
    mov     x21, #0                 /* r = 0 */
    mov     x22, x0                 /* seed */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_sim_pipe_init)
    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_prng_seed)
    add     x0, sp, #96             /* win */
    mov     x1, #0                  /* anchor_l2 = 0 */
    mov     x2, #500                /* max_lag = 500 */
    mov     x3, #4                  /* max_inflight = 4 */
    bl      SYM(mako_pwin_init)
    cbnz    x0, .Lspru_fail
.Lspru_loop:
    cmp     x21, x20
    b.hs    .Lspru_check
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x3, x0                  /* fault_word */
    mov     x0, x19
    add     x1, sp, #96             /* win */
    mov     x2, x21
    bl      SYM(mako_sim_pipe_round)
    cbnz    x0, .Lspru_ret
    add     x21, x21, #1
    b       .Lspru_loop
.Lspru_check:
    ldr     x1, [x19, #PIPED_SKIPPED_COUNT]
    cbnz    x1, .Lspru_crypto
    ldr     x2, [x19, #PIPED_BOND_LEAK]
    cbnz    x2, .Lspru_crypto
    mov     x0, #MAKO_OK
    b       .Lspru_ret
.Lspru_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lspru_ret
.Lspru_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lspru_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
FN_END mako_sim_pipeline_run

/* 13. i64 mako_sim_pipeline_swarm(u64 first_seed, u64 count,
 *                                 u64 *out_xor_digest) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_pipeline_swarm
    sub     sp, sp, #192
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [64..191]=MakoPipeDstState(128B) */
    mov     x19, x0                 /* cur_seed */
    cmp     x1, #1
    mov     x3, #1
    csel    x1, x3, x1, lo
    mov     x3, #1024
    cmp     x1, x3
    csel    x20, x3, x1, hi         /* remaining in [1, 1024] */
    mov     x21, x2                 /* out_xor_digest */
    mov     x22, #0                 /* xor_acc */
.Lspsw_loop:
    cbz     x20, .Lspsw_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #16                 /* 16 intervals per seed */
    add     x2, sp, #64
    bl      SYM(mako_sim_pipeline_run)
    cbnz    x0, .Lspsw_ret
    ldr     x1, [sp, #64 + PIPED_DIGEST]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lspsw_loop
.Lspsw_ok:
    str     x22, [x21]
    mov     x0, #MAKO_OK
.Lspsw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #192
    ret
FN_END mako_sim_pipeline_swarm
