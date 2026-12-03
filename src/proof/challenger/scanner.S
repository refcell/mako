/* OP Stack L1 Dispute Game scanner, claim validator, and anchor selector
 * (base-proof-challenge scanner.rs, validator.rs, and anchor.rs parity). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"

.text
.p2align 2

/* u64 mako_scan_classify_game(u64 status, u64 game_type, u64 expected_type,
 *                             u64 tee_present, u64 zk_present, u64 countered_p1) -> SCAN_CAT_*. */
FN_BEGIN mako_scan_classify_game
    cmp     x0, #FDG_IN_PROGRESS
    b.ne    .Lscg_skip
    cmp     x1, x2
    b.ne    .Lscg_skip
    cbz     x3, .Lscg_no_tee
    /* tee_present != 0 */
    cbz     x4, .Lscg_inv_tee
    /* both tee_present != 0 and zk_present != 0 */
    cbnz    x5, .Lscg_fraud_zk
    mov     x0, #SCAN_CAT_INVALID_DUAL
    ret
.Lscg_fraud_zk:
    mov     x0, #SCAN_CAT_FRAUD_ZK_CHALLENGE
    ret
.Lscg_inv_tee:
    mov     x0, #SCAN_CAT_INVALID_TEE
    ret
.Lscg_no_tee:
    cbz     x4, .Lscg_skip
    mov     x0, #SCAN_CAT_INVALID_ZK
    ret
.Lscg_skip:
    mov     x0, #SCAN_CAT_SKIP
    ret
FN_END mako_scan_classify_game

/* i64 mako_scan_checkpoint_block(u64 start_block, u64 interval, u64 idx, u64 *out_block).
 * Overflow-safe computation of start_block + interval * idx (rejects interval == 0). */
FN_BEGIN mako_scan_checkpoint_block
    cbz     x1, .Lscb_inv
    mul     x4, x1, x2
    umulh   x5, x1, x2
    cbnz    x5, .Lscb_ovf
    adds    x6, x0, x4
    b.cs    .Lscb_ovf
    str     x6, [x3]
    mov     x0, #MAKO_OK
    ret
.Lscb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lscb_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_scan_checkpoint_block

/* i64 mako_scan_validate_range(u64 start_block, u64 end_block, u64 interval, u64 *out_count).
 * Requires interval != 0, end > start, and (end - start) % interval == 0. */
FN_BEGIN mako_scan_validate_range
    cbz     x2, .Lsvr_inv
    cmp     x1, x0
    b.ls    .Lsvr_inv
    sub     x4, x1, x0
    udiv    x5, x4, x2
    msub    x6, x5, x2, x4
    cbnz    x6, .Lsvr_inv
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Lsvr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_scan_validate_range

/* u64 mako_scan_find_first_mismatch(const u8 *claimed, const u8 *expected, u64 count,
 *                                   u64 *out_idx) -> 1 on mismatch, 0 ok. */
FN_BEGIN mako_scan_find_first_mismatch
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* claimed */
    mov     x20, x1                     /* expected */
    mov     x21, x2                     /* count */
    mov     x22, x3                     /* out_idx */
    mov     x23, #0                     /* i */
.Lsfm_loop:
    cmp     x23, x21
    b.hs    .Lsfm_ok
    lsl     x4, x23, #5
    add     x0, x19, x4
    add     x1, x20, x4
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lsfm_diff
    add     x23, x23, #1
    b       .Lsfm_loop
.Lsfm_diff:
    str     x23, [x22]
    mov     x0, #1
    b       .Lsfm_ret
.Lsfm_ok:
    mov     x0, #0
.Lsfm_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_scan_find_first_mismatch

/* u64 mako_scan_decide_action(const MakoScanGame *game, u64 expected_type,
 *                             const u8 *expected_root, u64 *out_cat) -> 1 if actionable, 0 skip. */
FN_BEGIN mako_scan_decide_action
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* game */
    mov     x20, x2                     /* expected_root */
    mov     x21, x3                     /* out_cat */
    ldr     x0, [x19, #SGAM_STATUS]
    mov     x2, x1                      /* expected_type */
    ldr     x1, [x19, #SGAM_GAME_TYPE]
    ldr     x3, [x19, #SGAM_TEE_PRESENT]
    ldr     x4, [x19, #SGAM_ZK_PRESENT]
    ldr     x5, [x19, #SGAM_COUNTERED_P1]
    bl      SYM(mako_scan_classify_game)
    mov     x22, x0
    cbz     x22, .Lsda_no
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_b256_eq)
    cmp     x22, #SCAN_CAT_FRAUD_ZK_CHALLENGE
    b.eq    .Lsda_zk_ch
    /* Proposal categories (TEE/ZK/Dual): act iff claimed != expected (eq == 0). */
    cbnz    x0, .Lsda_no
    b       .Lsda_act
.Lsda_zk_ch:
    /* Fraudulent ZK challenge: act iff original claimed == expected (eq != 0). */
    cbz     x0, .Lsda_no
.Lsda_act:
    str     x22, [x21]
    mov     x0, #1
    b       .Lsda_ret
.Lsda_no:
    str     xzr, [x21]
    mov     x0, #0
.Lsda_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_scan_decide_action

/* i64 mako_scan_window(const MakoScanGame *games, const u8 *expected_roots, u64 game_count,
 *                      u64 expected_type, MakoScanAction *actions, u64 actions_cap,
 *                      u64 *out_emitted) -> MAKO_OK or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_scan_window
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..103] = cat_tmp */
    mov     x19, x0                     /* games */
    mov     x20, x1                     /* expected_roots */
    mov     x21, x2                     /* game_count */
    mov     x22, x3                     /* expected_type */
    mov     x23, x4                     /* actions */
    mov     x24, x5                     /* actions_cap */
    mov     x25, x6                     /* out_emitted */
    mov     x26, #0                     /* i */
    mov     x27, #0                     /* emitted */
.Lsw_loop:
    cmp     x26, x21
    b.hs    .Lsw_done
    lsl     x8, x26, #7
    add     x28, x19, x8                /* &games[i] */
    mov     x0, x28
    mov     x1, x22
    lsl     x9, x26, #5
    add     x2, x20, x9                 /* &expected_roots[i] */
    add     x3, sp, #96
    bl      SYM(mako_scan_decide_action)
    cbz     x0, .Lsw_next
    cmp     x27, x24
    b.hs    .Lsw_ovf
    ldr     x10, [sp, #96]              /* cat */
    ldr     x11, [x28, #SGAM_COUNTERED_P1]
    sub     x12, x11, #1
    cmp     x11, #0
    csel    x11, xzr, x12, eq           /* 0-based challenged_idx or 0 */
    ldr     x13, [x28, #SGAM_L2_BLOCK]
    lsl     x14, x27, #5
    add     x14, x23, x14
    str     x26, [x14, #SACT_GAME_IDX]
    str     x10, [x14, #SACT_CATEGORY]
    str     x11, [x14, #SACT_CHECKPOINT_IDX]
    str     x13, [x14, #SACT_TARGET_BLOCK]
    add     x27, x27, #1
.Lsw_next:
    add     x26, x26, #1
    b       .Lsw_loop
.Lsw_done:
    str     x27, [x25]
    mov     x0, #MAKO_OK
    b       .Lsw_ret
.Lsw_ovf:
    str     x27, [x25]
    mov     x0, #MAKO_ERR_OVERFLOW
.Lsw_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_scan_window

/* u64 mako_scan_select_next_anchor(const MakoScanGame *games, u64 game_count, u64 expected_type,
 *                                  u64 cur_anchor_l2, u64 *out_game_idx) -> 1 if found, 0 none. */
FN_BEGIN mako_scan_select_next_anchor
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* games */
    mov     x20, x1                     /* game_count */
    mov     x21, x2                     /* expected_type */
    mov     x22, x3                     /* cur_anchor_l2 */
    mov     x23, x4                     /* out_game_idx */
    mov     x24, #0                     /* i */
    mov     x25, #0                     /* found (0|1) */
    mov     x26, #0                     /* best_idx */
    mov     x27, x22                    /* best_l2 = cur_anchor_l2 */
.Lsna_loop:
    cmp     x24, x20
    b.hs    .Lsna_done
    lsl     x8, x24, #7
    add     x28, x19, x8
    ldr     x9, [x28, #SGAM_GAME_TYPE]
    cmp     x9, x21
    b.ne    .Lsna_next
    ldr     x0, [x28, #SGAM_FLAGS]
    mov     x1, x27                     /* require strictly > best_l2 (>= cur_anchor_l2) */
    ldr     x2, [x28, #SGAM_L2_BLOCK]
    bl      SYM(mako_anchor_eval_preflight)
    cbnz    x0, .Lsna_next
    ldr     x27, [x28, #SGAM_L2_BLOCK]
    mov     x26, x24
    mov     x25, #1
.Lsna_next:
    add     x24, x24, #1
    b       .Lsna_loop
.Lsna_done:
    cbz     x25, .Lsna_none
    str     x26, [x23]
.Lsna_none:
    mov     x0, x25
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_scan_select_next_anchor
