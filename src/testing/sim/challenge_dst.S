/* Multi-game Proposer + Challenger Scanner + DelayedWETH settlement DST across L1 epochs.
 * Verifies zero bad finalizations, 100% ETH bond conservation, and monotonic anchor progress. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../proof/challenger/challenger_defs.inc"
#include "../../proof/proposer/proposer_defs.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* void mako_sim_ch_init(MakoChallengeEpoch *ep, u64 seed, u64 start_ts, u64 delay, u64 anchor). */
FN_BEGIN mako_sim_ch_init
    stp     x1, x2, [x0, #CHEP_SEED]
    stp     x3, x4, [x0, #CHEP_HOLD_DELAY]
    stp     xzr, xzr, [x0, #CHEP_PROPOSED]
    stp     xzr, xzr, [x0, #CHEP_SETTLED]
    ret
FN_END mako_sim_ch_init

/* void mako_sim_ch_build_epoch(u64 *prng, u64 base_l2, u64 l1_now, u64 game_type,
 *     MakoScanGame *games, u8 *expected_roots, u64 count). Generates <= 8 seeded games. */
FN_BEGIN mako_sim_ch_build_epoch
    cmp     x6, #8
    b.hi    .Lscb_ret0
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* prng */
    mov     x20, x1                     /* base_l2 */
    mov     x21, x2                     /* l1_now */
    mov     x22, x3                     /* game_type */
    mov     x23, x4                     /* games */
    mov     x24, x5                     /* expected_roots */
    mov     x25, x6                     /* count */
    mov     x26, #0                     /* i */
.Lscb_loop:
    cmp     x26, x25
    b.hs    .Lscb_done
    lsl     x8, x26, #7
    add     x27, x23, x8                /* &games[i] */
    mov     x0, x27
    mov     x1, #SGAM_SIZE
    bl      SYM(mako_bytes_zero)
    lsl     x8, x26, #5
    add     x28, x24, x8                /* &expected_roots[i] */
    mov     x0, x28
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x28, #0]
    str     x0, [x27, #SGAM_CLAIMED_ROOT]
    /* role = rnd & 7: 0..3 honest TEE, 4..5 bad TEE, 6 bad ZK, 7 fraud ZK challenge. */
    and     x9, x0, #7
    str     x22, [x27, #SGAM_GAME_TYPE]
    add     x10, x26, #1
    mov     x11, #100
    madd    x10, x10, x11, x20          /* l2_block = base_l2 + (i+1)*100 */
    str     x10, [x27, #SGAM_L2_BLOCK]
    mov     x11, #ANCHOR_FLG_RESPECTED
    str     x11, [x27, #SGAM_FLAGS]
    str     x21, [x27, #SGAM_CREATED_AT]
    cmp     x9, #4
    b.lo    .Lscb_honest
    cmp     x9, #6
    b.lo    .Lscb_bad_tee
    b.eq    .Lscb_bad_zk
    /* Fraudulent ZK challenge against an honest TEE proposal (countered_p1 = 1). */
    mov     x10, #1
    str     x10, [x27, #SGAM_TEE_PRESENT]
    str     x10, [x27, #SGAM_ZK_PRESENT]
    str     x10, [x27, #SGAM_COUNTERED_P1]
    b       .Lscb_next
.Lscb_bad_zk:
    eor     x0, x0, #0xff
    str     x0, [x27, #SGAM_CLAIMED_ROOT]
    mov     x10, #1
    str     x10, [x27, #SGAM_ZK_PRESENT]
    b       .Lscb_next
.Lscb_bad_tee:
    eor     x0, x0, #0xf
    str     x0, [x27, #SGAM_CLAIMED_ROOT]
.Lscb_honest:
    mov     x10, #1
    str     x10, [x27, #SGAM_TEE_PRESENT]
.Lscb_next:
    add     x26, x26, #1
    b       .Lscb_loop
.Lscb_done:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
.Lscb_ret0:
    ret
FN_END mako_sim_ch_build_epoch

/* i64 mako_sim_ch_apply_actions(MakoChallengeEpoch *ep, MakoScanGame *games, u64 game_count,
 *     const MakoScanAction *actions, u64 act_count, MakoBondLedger *ledger) -> MAKO_OK / ERR. */
FN_BEGIN mako_sim_ch_apply_actions
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ep */
    mov     x20, x1                     /* games */
    mov     x21, x2                     /* game_count */
    mov     x22, x3                     /* actions */
    mov     x23, x4                     /* act_count */
    mov     x24, x5                     /* ledger */
    mov     x25, #0                     /* k */
.Lsca_loop:
    cmp     x25, x23
    b.hs    .Lsca_ok
    lsl     x8, x25, #5
    add     x8, x22, x8                 /* &actions[k] */
    ldr     x9, [x8, #SACT_GAME_IDX]
    cmp     x9, x21
    b.hs    .Lsca_inv
    ldr     x10, [x8, #SACT_CATEGORY]
    lsl     x11, x9, #7
    add     x26, x20, x11               /* &games[idx] */
    cmp     x10, #SCAN_CAT_FRAUD_ZK_CHALLENGE
    b.eq    .Lsca_refute
    /* Nullify/challenge dishonest proposal -> CHALLENGER_WINS & slash bond to challenger(2). */
    mov     x12, #FDG_CHALLENGER_WINS
    str     x12, [x26, #SGAM_STATUS]
    mov     x0, x24
    mov     x1, x9
    mov     x2, #2
    bl      SYM(mako_fdg_bond_slash)
    cbnz    x0, .Lsca_ret
    ldr     x12, [x19, #CHEP_CHALLENGED]
    add     x12, x12, #1
    str     x12, [x19, #CHEP_CHALLENGED]
    b       .Lsca_next
.Lsca_refute:
    /* Refute fraudulent ZK challenge -> honest original proposal wins. */
    str     xzr, [x26, #SGAM_ZK_PRESENT]
    mov     x12, #FDG_DEFENDER_WINS
    str     x12, [x26, #SGAM_STATUS]
    ldr     x12, [x26, #SGAM_FLAGS]
    orr     x12, x12, #(ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    str     x12, [x26, #SGAM_FLAGS]
.Lsca_next:
    add     x25, x25, #1
    b       .Lsca_loop
.Lsca_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lsca_ret
.Lsca_ok:
    mov     x0, #MAKO_OK
.Lsca_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_sim_ch_apply_actions

/* i64 mako_sim_ch_finalize_epoch(MakoChallengeEpoch *ep, MakoScanGame *games,
 *     const u8 *expected_roots, u64 game_count, u64 game_type, MakoBondLedger *ledger) -> 0/ERR. */
FN_BEGIN mako_sim_ch_finalize_epoch
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    ldp     x8, x9, [x19, #CHEP_L1_NOW]
    add     x8, x8, x9
    add     x8, x8, #1
    str     x8, [x19, #CHEP_L1_NOW]
    mov     x25, #0
.Lscf_loop:
    cmp     x25, x22
    b.hs    .Lscf_audit
    add     x26, x20, x25, lsl #7
    ldr     x9, [x26, #SGAM_STATUS]
    cmp     x9, #FDG_IN_PROGRESS
    b.ne    .Lscf_chk_bad
    mov     x9, #FDG_DEFENDER_WINS
    str     x9, [x26, #SGAM_STATUS]
    ldr     x10, [x26, #SGAM_FLAGS]
    orr     x10, x10, #(ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    str     x10, [x26, #SGAM_FLAGS]
.Lscf_chk_bad:
    cmp     x9, #FDG_DEFENDER_WINS
    b.ne    .Lscf_settle
    mov     x0, x26
    add     x1, x21, x25, lsl #5
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lscf_settle
    ldr     x10, [x19, #CHEP_BAD_FINAL]
    add     x10, x10, #1
    str     x10, [x19, #CHEP_BAD_FINAL]
.Lscf_settle:
    ldr     x0, [x19, #CHEP_L1_NOW]
    ldr     x1, [x26, #SGAM_CREATED_AT]
    ldr     x2, [x19, #CHEP_HOLD_DELAY]
    mov     x3, #1000
    bl      SYM(mako_dweth_can_withdraw)
    cbz     x0, .Lscf_next
    mov     x0, x24
    mov     x1, x25
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_fdg_bond_settle)
    cbnz    x0, .Lscf_ret
    ldr     x10, [x19, #CHEP_SETTLED]
    add     x10, x10, #1
    str     x10, [x19, #CHEP_SETTLED]
.Lscf_next:
    add     x25, x25, #1
    b       .Lscf_loop
.Lscf_audit:
    mov     x0, x24
    bl      SYM(mako_fdg_bond_audit)
    cbnz    x0, .Lscf_ret
    ldr     x8, [x19, #CHEP_BAD_FINAL]
    cbnz    x8, .Lscf_viol
    mov     x0, x20
    mov     x1, x22
    mov     x2, x23
    ldr     x3, [x19, #CHEP_ANCHOR_L2]
    add     x4, sp, #96
    bl      SYM(mako_scan_select_next_anchor)
    cbz     x0, .Lscf_ok
    ldr     x9, [sp, #96]
    cmp     x9, x22
    b.hs    .Lscf_viol
    add     x9, x20, x9, lsl #7
    ldr     x10, [x9, #SGAM_L2_BLOCK]
    str     x10, [x19, #CHEP_ANCHOR_L2]
.Lscf_ok:
    mov     x0, #MAKO_OK
    b       .Lscf_ret
.Lscf_viol:
    mov     x0, #MAKO_ERR_INVALID
.Lscf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_sim_ch_finalize_epoch

/* i64 mako_sim_ch_fund_epoch(MakoBondLedger *l, MakoBondEntry *e, u64 count) -> 0 / ERR. */
FN_BEGIN mako_sim_ch_fund_epoch
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, #0
    bl      SYM(mako_fdg_bond_init)
.Lscfe_loop:
    cmp     x21, x20
    b.hs    .Lscfe_ok
    mov     x0, x19
    mov     x1, #1
    mov     x2, #1000
    bl      SYM(mako_fdg_bond_deposit)
    tbnz    x0, #63, .Lscfe_ret
    add     x21, x21, #1
    b       .Lscfe_loop
.Lscfe_ok:
    mov     x0, #MAKO_OK
.Lscfe_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_ch_fund_epoch


/* i64 mako_sim_challenge_scenario(u64 seed, u64 epochs, u64 *out_digest) -> MAKO_OK / ERR.
 * Runs epochs (<= 64) of 4-game Proposer + Scanner + DelayedWETH settlement DST. */
FN_BEGIN mako_sim_challenge_scenario
    cmp     x1, #64
    b.hi    .Lscs_inv
    sub     sp, sp, #1152
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
    mov     x23, #0
    add     x0, sp, #96
    mov     x1, x19
    bl      SYM(mako_prng_seed)
    add     x0, sp, #128
    mov     x1, x19
    mov     x2, #10000
    movz    x3, #0x3b00
    movk    x3, #0x0009, lsl #16
    mov     x4, #1000
    bl      SYM(mako_sim_ch_init)
.Lscs_loop:
    cmp     x22, x20
    b.hs    .Lscs_ok
    add     x0, sp, #192
    add     x1, sp, #240
    mov     x2, #4
    bl      SYM(mako_sim_ch_fund_epoch)
    cbnz    x0, .Lscs_ret
    add     x0, sp, #96
    ldr     x1, [sp, #128 + CHEP_ANCHOR_L2]
    ldr     x2, [sp, #128 + CHEP_L1_NOW]
    mov     x3, #9
    add     x4, sp, #368
    add     x5, sp, #880
    mov     x6, #4
    bl      SYM(mako_sim_ch_build_epoch)
    add     x0, sp, #368
    add     x1, sp, #880
    mov     x2, #4
    mov     x3, #9
    add     x4, sp, #1008
    mov     x5, #4
    add     x6, sp, #1136
    bl      SYM(mako_scan_window)
    cbnz    x0, .Lscs_ret
    add     x0, sp, #128
    add     x1, sp, #368
    mov     x2, #4
    add     x3, sp, #1008
    ldr     x4, [sp, #1136]
    add     x5, sp, #192
    bl      SYM(mako_sim_ch_apply_actions)
    cbnz    x0, .Lscs_ret
    add     x0, sp, #128
    add     x1, sp, #368
    add     x2, sp, #880
    mov     x3, #4
    mov     x4, #9
    add     x5, sp, #192
    bl      SYM(mako_sim_ch_finalize_epoch)
    cbnz    x0, .Lscs_ret
    ldr     x8, [sp, #128 + CHEP_ANCHOR_L2]
    ldp     x9, x10, [sp, #128 + CHEP_CHALLENGED]
    eor     x8, x8, x9, lsl #16
    eor     x8, x8, x10, lsl #32
    eor     x23, x23, x8
    add     x22, x22, #1
    b       .Lscs_loop
.Lscs_ok:
    mov     x0, #MAKO_OK
.Lscs_ret:
    mov     x1, x21
    mov     x2, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1152
    cbnz    x0, .Lscs_out
    str     x2, [x1]
.Lscs_out:
    ret
.Lscs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_challenge_scenario

/* i64 mako_sim_challenge_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_challenge_swarm
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cur_dig */
    mov     x19, x0                     /* cur_seed */
    movz    x3, #0x86a0
    movk    x3, #0x0001, lsl #16        /* cap 100_000 */
    cmp     x1, x3
    csel    x20, x1, x3, ls             /* remaining */
    mov     x21, x2                     /* out_xor_digest */
    mov     x22, #0                     /* xor_acc */
.Lscsw_loop:
    cbz     x20, .Lscsw_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #8                      /* 8 hold-period epochs = 32 games/seed */
    add     x2, sp, #48
    bl      SYM(mako_sim_challenge_scenario)
    cbnz    x0, .Lscsw_ret
    ldr     x1, [sp, #48]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lscsw_loop
.Lscsw_ok:
    mov     x0, #MAKO_OK
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    ret
.Lscsw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_challenge_swarm
