/* Unit, security-invariant, and window tests for src/proof/challenger/scanner.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"
#include "../proposer/proposer_defs.inc"

.text
.p2align 2

/* i64 mako_test_challenger_scanner(void) -> 0 on pass. */
FN_BEGIN mako_test_challenger_scanner
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..543]  = games[4] (4 * 128B = 512B)
     * [544..671] = expected_roots[4] (4 * 32B = 128B)
     * [672..799] = actions[4] (4 * 32B = 128B)
     * [800..831] = scratch out_u64s (32B) */

    /* 1. Classify all 5 paths of base-proof-challenge GameCategory. */
    /* TEE only -> INVALID_TEE (1) */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #1
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_scan_classify_game)
    cmp     x0, #SCAN_CAT_INVALID_TEE
    b.ne    .Lsct_fail
    /* TEE + ZK + countered_p1=3 -> FRAUD_ZK_CHALLENGE (2) */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #1
    mov     x4, #1
    mov     x5, #3
    bl      SYM(mako_scan_classify_game)
    cmp     x0, #SCAN_CAT_FRAUD_ZK_CHALLENGE
    b.ne    .Lsct_fail
    /* ZK only -> INVALID_ZK (3) */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #0
    mov     x4, #1
    mov     x5, #0
    bl      SYM(mako_scan_classify_game)
    cmp     x0, #SCAN_CAT_INVALID_ZK
    b.ne    .Lsct_fail
    /* Dual unchallenged -> INVALID_DUAL (4) */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #1
    mov     x4, #1
    mov     x5, #0
    bl      SYM(mako_scan_classify_game)
    cmp     x0, #SCAN_CAT_INVALID_DUAL
    b.ne    .Lsct_fail
    /* Fully nullified (tee=0, zk=0) or resolved or wrong type -> SKIP (0) */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_scan_classify_game)
    cbnz    x0, .Lsct_fail
    mov     x0, #FDG_DEFENDER_WINS
    mov     x1, #9
    mov     x2, #9
    mov     x3, #1
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_scan_classify_game)
    cbnz    x0, .Lsct_fail

    /* 2. Checkpoint arithmetic & overflow rejection. */
    mov     x0, #1000
    mov     x1, #100
    mov     x2, #7
    add     x3, sp, #800
    bl      SYM(mako_scan_checkpoint_block)
    cbnz    x0, .Lsct_fail
    ldr     x0, [sp, #800]
    cmp     x0, #1700
    b.ne    .Lsct_fail
    /* interval == 0 -> INVALID */
    mov     x0, #1000
    mov     x1, #0
    mov     x2, #7
    add     x3, sp, #800
    bl      SYM(mako_scan_checkpoint_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lsct_fail
    /* Range validation: [1000..1500] step 100 -> 5; [1000..1501] -> INVALID */
    mov     x0, #1000
    mov     x1, #1500
    mov     x2, #100
    add     x3, sp, #800
    bl      SYM(mako_scan_validate_range)
    cbnz    x0, .Lsct_fail
    ldr     x0, [sp, #800]
    cmp     x0, #5
    b.ne    .Lsct_fail
    mov     x0, #1000
    mov     x1, #1501
    mov     x2, #100
    add     x3, sp, #800
    bl      SYM(mako_scan_validate_range)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lsct_fail

    /* 3. Zero & populate 4 games + 4 expected roots in window. */
    add     x0, sp, #32
    mov     x1, #768
    bl      SYM(mako_bytes_zero)
    /* Game 0: honest TEE proposal (claimed == expected) -> MUST NOT act! */
    mov     x0, #0x11
    strb    w0, [sp, #32 + 0]
    strb    w0, [sp, #544 + 0]
    mov     x0, #9
    str     x0, [sp, #32 + SGAM_GAME_TYPE]
    mov     x0, #1
    str     x0, [sp, #32 + SGAM_TEE_PRESENT]
    mov     x0, #1100
    str     x0, [sp, #32 + SGAM_L2_BLOCK]

    /* Game 1: dishonest TEE proposal (claimed != expected) -> MUST act (cat=1)! */
    mov     x0, #0x22
    strb    w0, [sp, #32 + 128 + 0]
    mov     x0, #0x99
    strb    w0, [sp, #544 + 32 + 0]
    mov     x0, #9
    str     x0, [sp, #32 + 128 + SGAM_GAME_TYPE]
    mov     x0, #1
    str     x0, [sp, #32 + 128 + SGAM_TEE_PRESENT]
    mov     x0, #1200
    str     x0, [sp, #32 + 128 + SGAM_L2_BLOCK]

    /* Game 2: fraudulent ZK challenge on honest TEE root (countered_p1=4). */
    mov     x0, #0x33
    strb    w0, [sp, #32 + 256 + 0]
    strb    w0, [sp, #544 + 64 + 0]
    mov     x0, #9
    str     x0, [sp, #32 + 256 + SGAM_GAME_TYPE]
    mov     x0, #1
    str     x0, [sp, #32 + 256 + SGAM_TEE_PRESENT]
    str     x0, [sp, #32 + 256 + SGAM_ZK_PRESENT]
    mov     x0, #4
    str     x0, [sp, #32 + 256 + SGAM_COUNTERED_P1]
    mov     x0, #1300
    str     x0, [sp, #32 + 256 + SGAM_L2_BLOCK]

    /* Game 3: finalized DefenderWins anchor candidate at block 1500. */
    mov     x0, #9
    str     x0, [sp, #32 + 384 + SGAM_GAME_TYPE]
    mov     x0, #FDG_DEFENDER_WINS
    str     x0, [sp, #32 + 384 + SGAM_STATUS]
    mov     x0, #1500
    str     x0, [sp, #32 + 384 + SGAM_L2_BLOCK]
    mov     x0, #(ANCHOR_FLG_RESPECTED | ANCHOR_FLG_FINALIZED | ANCHOR_FLG_DEFENDER_WINS)
    str     x0, [sp, #32 + 384 + SGAM_FLAGS]

    /* Run mako_scan_window: expect exactly 2 actions (game 1 cat=1, game 2 cat=2 idx=3). */
    add     x0, sp, #32
    add     x1, sp, #544
    mov     x2, #4
    mov     x3, #9
    add     x4, sp, #672
    mov     x5, #4
    add     x6, sp, #800
    bl      SYM(mako_scan_window)
    cbnz    x0, .Lsct_fail
    ldr     x0, [sp, #800]
    cmp     x0, #2
    b.ne    .Lsct_fail
    ldr     x0, [sp, #672 + SACT_GAME_IDX]
    cmp     x0, #1
    b.ne    .Lsct_fail
    ldr     x0, [sp, #672 + SACT_CATEGORY]
    cmp     x0, #SCAN_CAT_INVALID_TEE
    b.ne    .Lsct_fail
    ldr     x0, [sp, #672 + 32 + SACT_GAME_IDX]
    cmp     x0, #2
    b.ne    .Lsct_fail
    ldr     x0, [sp, #672 + 32 + SACT_CATEGORY]
    cmp     x0, #SCAN_CAT_FRAUD_ZK_CHALLENGE
    b.ne    .Lsct_fail
    ldr     x0, [sp, #672 + 32 + SACT_CHECKPOINT_IDX]
    cmp     x0, #3
    b.ne    .Lsct_fail

    /* 4. find_first_mismatch on expected_roots vs mutated copy at index 2. */
    add     x0, sp, #672
    add     x1, sp, #544
    mov     x2, #128
    bl      SYM(mako_bytes_copy)
    mov     w0, #0xff
    strb    w0, [sp, #672 + 64]
    add     x0, sp, #672
    add     x1, sp, #544
    mov     x2, #4
    add     x3, sp, #800
    bl      SYM(mako_scan_find_first_mismatch)
    cmp     x0, #1
    b.ne    .Lsct_fail
    ldr     x0, [sp, #800]
    cmp     x0, #2
    b.ne    .Lsct_fail

    /* 5. select_next_anchor picks game 3 (l2=1500 > cur=1000). */
    add     x0, sp, #32
    mov     x1, #4
    mov     x2, #9
    mov     x3, #1000
    add     x4, sp, #800
    bl      SYM(mako_scan_select_next_anchor)
    cmp     x0, #1
    b.ne    .Lsct_fail
    ldr     x0, [sp, #800]
    cmp     x0, #3
    b.ne    .Lsct_fail

    mov     x0, #0
    b       .Lsct_ret
.Lsct_fail:
    mov     x0, #1
.Lsct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_challenger_scanner
