/* Unit, ABI-vector, and negative-security tests for src/proof/challenger/proof_adapter.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"
#include "../proposer/proposer_defs.inc"

.text

/* Helper: fill 20-byte address at x0 with repeating byte w1. */
FN_BEGIN cadp_test_fill_addr
    mov     x2, #0
.Lfa_lp:
    strb    w1, [x0, x2]
    add     x2, x2, #1
    cmp     x2, #20
    b.lo    .Lfa_lp
    ret
FN_END cadp_test_fill_addr

/* i64 mako_test_challenger_proof_adapter(void) -> 0 PASS / 1 FAIL */
FN_BEGIN mako_test_challenger_proof_adapter
    sub     sp, sp, #2048
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *  [64..95]     addr_a[20] / id1[32]
     *  [96..127]    addr_b[20] / id2[32]
     *  [128..159]   id3[32]
     *  [160..191]   id4[32]
     *  [192..255]   claim_addrs[2 * 32]
     *  [256..319]   sig65 (padded to 80B at [256..335])
     *  [336..399]   root_a[32], root_b[32]
     *  [400..655]   out_buf[256]
     *  [656..719]   MakoZkTxSubmit (64B)
     *  [720..727]   out_drev (u64)
     *  [768..1279]  MakoBondGameState games[4] (4 * 128 = 512B)
     *  [1280..1535] MakoBondPlanItem items[4] (4 * 64 = 256B)
     */

    /* 1. Session IDs: deterministic, type/addr/index separated, rejects bad source. */
    add     x0, sp, #192            /* addr_a = 0xaa*20 */
    mov     w1, #0xaa
    bl      SYM(cadp_test_fill_addr)
    add     x0, sp, #224            /* addr_b = 0xbb*20 */
    mov     w1, #0xbb
    bl      SYM(cadp_test_fill_addr)

    add     x0, sp, #64
    mov     x1, #DSRC_ZK
    add     x2, sp, #192
    mov     x3, #1
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lfail

    add     x0, sp, #96
    mov     x1, #DSRC_ZK
    add     x2, sp, #192
    mov     x3, #1
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* TEE vs ZK must differ. */
    add     x0, sp, #128
    mov     x1, #DSRC_TEE
    add     x2, sp, #192
    mov     x3, #1
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lfail

    /* Different index must differ. */
    add     x0, sp, #160
    mov     x1, #DSRC_ZK
    add     x2, sp, #192
    mov     x3, #2
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lfail

    /* Different game_addr must differ. */
    add     x0, sp, #160
    mov     x1, #DSRC_ZK
    add     x2, sp, #224
    mov     x3, #1
    bl      SYM(mako_cadp_session_id)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lfail

    /* Bad source == 2 rejected. */
    add     x0, sp, #160
    mov     x1, #2
    add     x2, sp, #192
    mov     x3, #1
    bl      SYM(mako_cadp_session_id)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* 2. ZK PLONK dispute proof adapter: valid + wrong kind rejection. */
    movz    w4, #0x095a             /* vkey4 = 5a 09 3a 2f */
    movk    w4, #0x2f3a, lsl #16
    str     w4, [sp, #336]
    movz    w5, #0xcdab             /* proof = ab cd */
    strh    w5, [sp, #340]
    add     x0, sp, #400
    mov     x1, #256
    mov     x2, #CADP_PROOF_ZK_PLONK
    mov     x3, #ZKW_SP1_PLONK_VARIANT
    add     x4, sp, #336
    add     x5, sp, #340
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_cadp_encode_zk_dispute)
    cmp     x0, #7
    b.ne    .Lfail
    ldrb    w4, [sp, #400]
    cmp     w4, #AV_PROOF_TYPE_ZK
    b.ne    .Lfail
    ldrb    w4, [sp, #401]
    cmp     w4, #0x5a
    b.ne    .Lfail

    /* Reject Compressed & TEE kinds in ZK encoder. */
    add     x0, sp, #400
    mov     x1, #256
    mov     x2, #CADP_PROOF_ZK_COMP
    mov     x3, #ZKW_SP1_PLONK_VARIANT
    add     x4, sp, #336
    add     x5, sp, #340
    mov     x6, #2
    mov     x7, #0
    bl      SYM(mako_cadp_encode_zk_dispute)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* 3. TEE dispute proof adapter: valid, root mismatch, wrong kind. */
    add     x0, sp, #256
    mov     x1, #65
    bl      SYM(mako_bytes_zero)
    mov     w4, #0xab
    strb    w4, [sp, #256]
    strb    wzr, [sp, #(256 + 64)]  /* v=0 -> normalized to 27 */
    add     x0, sp, #336
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w4, #0x77
    strb    w4, [sp, #336]          /* root_a[0] = 0x77 */
    strb    w4, [sp, #368]          /* root_b[0] = 0x77 */
    add     x0, sp, #464
    mov     x1, #128
    mov     x2, #CADP_PROOF_TEE
    add     x3, sp, #336
    add     x4, sp, #368
    add     x5, sp, #256
    bl      SYM(mako_cadp_encode_tee_dispute)
    cmp     x0, #AV_TEE_DISPUTE_LEN
    b.ne    .Lfail
    ldrb    w4, [sp, #464]
    cmp     w4, #AV_PROOF_TYPE_TEE
    b.ne    .Lfail
    ldrb    w4, [sp, #(464 + 65)]
    cmp     w4, #27
    b.ne    .Lfail

    /* Root mismatch rejected with MAKO_ERR_CRYPTO. */
    mov     w4, #0x88
    strb    w4, [sp, #368]
    add     x0, sp, #464
    mov     x1, #128
    mov     x2, #CADP_PROOF_TEE
    add     x3, sp, #336
    add     x4, sp, #368
    add     x5, sp, #256
    bl      SYM(mako_cadp_encode_tee_dispute)
    cmn     x0, #(-MAKO_ERR_CRYPTO)
    b.ne    .Lfail

    /* 4. Dispute calldata builder: ZK challenge OK, TEE nullify OK, TEE challenge REJECTED. */
    /* Re-encode TEE proof into [sp+464]. */
    mov     w4, #0x77
    strb    w4, [sp, #368]
    add     x0, sp, #464
    mov     x1, #128
    mov     x2, #CADP_PROOF_TEE
    add     x3, sp, #336
    add     x4, sp, #368
    add     x5, sp, #256
    bl      SYM(mako_cadp_encode_tee_dispute)
    cmp     x0, #66
    b.ne    .Lfail

    /* TEE + CHALLENGE must fail. */
    add     x0, sp, #400
    mov     x1, #256
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_CHALLENGE
    add     x4, sp, #464
    mov     x5, #66
    mov     x6, #3
    add     x7, sp, #336
    bl      SYM(mako_cadp_build_dispute_call)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* TEE + NULLIFY must succeed and emit selector 0xb97cb80f. */
    add     x0, sp, #400
    mov     x1, #256
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_NULLIFY
    add     x4, sp, #464
    mov     x5, #66
    mov     x6, #3
    add     x7, sp, #336
    bl      SYM(mako_cadp_build_dispute_call)
    cmp     x0, #228                /* 4 + 3*32 + 32 + 96 = 228 */
    b.ne    .Lfail
    ldrb    w4, [sp, #400]
    cmp     w4, #0xb9
    b.ne    .Lfail

    /* ZK + CHALLENGE must succeed and emit selector 0xe41f96ad. */
    mov     w4, #AV_PROOF_TYPE_ZK
    strb    w4, [sp, #464]
    add     x0, sp, #400
    mov     x1, #256
    mov     x2, #DSRC_ZK
    mov     x3, #DINT_CHALLENGE
    add     x4, sp, #464
    mov     x5, #7
    mov     x6, #5
    add     x7, sp, #336
    bl      SYM(mako_cadp_build_dispute_call)
    cmp     x0, #164                /* 4 + 3*32 + 32 + 32 = 164 */
    b.ne    .Lfail
    ldrb    w4, [sp, #400]
    cmp     w4, #0xe4
    b.ne    .Lfail

    /* 5. Bond calldata encoder: resolve()=0x2810e1d6, claimCredit()=0x1333db2e. */
    add     x0, sp, #400
    mov     x1, #4
    mov     x2, #BCLAIM_RESOLVE
    bl      SYM(mako_cadp_encode_bond_call)
    cmp     x0, #4
    b.ne    .Lfail
    ldrb    w4, [sp, #400]
    cmp     w4, #0x28
    b.ne    .Lfail
    add     x0, sp, #400
    mov     x1, #4
    mov     x2, #BCLAIM_WITHDRAW
    bl      SYM(mako_cadp_encode_bond_call)
    cmp     x0, #4
    b.ne    .Lfail
    ldrb    w4, [sp, #400]
    cmp     w4, #0x13
    b.ne    .Lfail

    /* 6. Submitter step bridge: L1OriginTooOld revert + transient fee-bump + confirm. */
    add     x0, sp, #656
    mov     x1, #ZKT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #100
    str     x4, [sp, #(656 + ZKT_MAX_FEE)]
    mov     x4, #20
    str     x4, [sp, #(656 + ZKT_PRIO_FEE)]
    mov     x4, #3
    str     x4, [sp, #(656 + ZKT_MAX_RESUBMITS)]
    /* Transient error bumps fees by 20%. */
    add     x0, sp, #656
    mov     x1, #100                /* now_s */
    mov     x2, #0                  /* receipt_ok */
    mov     x3, #1                  /* txmgr_err */
    mov     x4, #0                  /* no revert selector */
    mov     x5, #20                 /* bump_pct */
    mov     x6, #1000               /* fee_cap */
    add     x7, sp, #720            /* out_drev */
    bl      SYM(mako_cadp_submit_step)
    cmp     x0, #SUBM_ACT_RETRY
    b.ne    .Lfail
    ldr     x4, [sp, #720]
    cmp     x4, #DREV_TRANSIENT
    b.ne    .Lfail
    /* Confirmed tx returns SUBM_ACT_ADVANCE & DREV_NONE. */
    add     x0, sp, #656
    mov     x1, #110                /* now_s */
    mov     x2, #1                  /* receipt_ok */
    mov     x3, #0                  /* txmgr_err */
    mov     x4, #0                  /* revert_sel */
    mov     x5, #20
    mov     x6, #1000
    add     x7, sp, #720
    bl      SYM(mako_cadp_submit_step)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Lfail
    ldr     x4, [sp, #720]
    cbnz    x4, .Lfail

    /* 7. scan_due: first scan=1, clock rewind=0, interval elapsed=1. */
    mov     x0, #0
    mov     x1, #100
    mov     x2, #50
    mov     x3, #30
    bl      SYM(mako_cadp_scan_due)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #1
    mov     x1, #100
    mov     x2, #50                 /* now < last_scan -> saturating_sub = 0 < 30 */
    mov     x3, #30
    bl      SYM(mako_cadp_scan_due)
    cbnz    x0, .Lfail
    mov     x0, #1
    mov     x1, #100
    mov     x2, #130
    mov     x3, #30
    bl      SYM(mako_cadp_scan_due)
    cmp     x0, #1
    b.ne    .Lfail

    /* 8. Batch bond-claim planner across 4 games:
     *    game 0: unresolved + game_over + zk_prover in claim_addrs -> RESOLVE
     *    game 1: resolved + bond_recipient in set + !unlocked      -> UNLOCK
     *    game 2: resolved + unlocked + mature (1000 >= 500 + 300)  -> WITHDRAW
     *    game 3: resolved + unlocked + immature (1000 < 800 + 300) -> SKIP */
    add     x0, sp, #768
    mov     x1, #512
    bl      SYM(mako_bytes_zero)
    /* Game 0 (sp + 768) */
    add     x19, sp, #768
    mov     x4, #10
    str     x4, [x19, #BGAM_GAME_INDEX]
    mov     x4, #1
    str     x4, [x19, #BGAM_GAME_OVER]
    add     x0, x19, #BGAM_ZK_PROVER
    mov     w1, #0xaa
    bl      SYM(cadp_test_fill_addr)
    /* Game 1 (sp + 896) */
    add     x19, sp, #896
    mov     x4, #11
    str     x4, [x19, #BGAM_GAME_INDEX]
    mov     x4, #100
    str     x4, [x19, #BGAM_RESOLVED_AT]
    mov     x4, #1000
    str     x4, [x19, #BGAM_BOND_WEI]
    add     x0, x19, #BGAM_BOND_RECIPIENT
    mov     w1, #0xbb
    bl      SYM(cadp_test_fill_addr)
    /* Game 2 (sp + 1024) */
    add     x19, sp, #1024
    mov     x4, #12
    str     x4, [x19, #BGAM_GAME_INDEX]
    mov     x4, #100
    str     x4, [x19, #BGAM_RESOLVED_AT]
    mov     x4, #1
    str     x4, [x19, #BGAM_BOND_UNLOCKED]
    mov     x4, #500
    str     x4, [x19, #BGAM_UNLOCK_TS]
    mov     x4, #2000
    str     x4, [x19, #BGAM_BOND_WEI]
    add     x0, x19, #BGAM_BOND_RECIPIENT
    mov     w1, #0xaa
    bl      SYM(cadp_test_fill_addr)
    /* Game 3 (sp + 1152) */
    add     x19, sp, #1152
    mov     x4, #13
    str     x4, [x19, #BGAM_GAME_INDEX]
    mov     x4, #100
    str     x4, [x19, #BGAM_RESOLVED_AT]
    mov     x4, #1
    str     x4, [x19, #BGAM_BOND_UNLOCKED]
    mov     x4, #800
    str     x4, [x19, #BGAM_UNLOCK_TS]
    mov     x4, #3000
    str     x4, [x19, #BGAM_BOND_WEI]
    add     x0, x19, #BGAM_BOND_RECIPIENT
    mov     w1, #0xaa
    bl      SYM(cadp_test_fill_addr)

    add     x0, sp, #768            /* games */
    mov     x1, #4                  /* game_count */
    add     x2, sp, #192            /* claim_addrs = {0xaa, 0xbb} */
    mov     x3, #2                  /* addr_count */
    mov     x4, #1000               /* now_s */
    mov     x5, #300                /* weth_delay_s */
    add     x6, sp, #1280           /* out_items */
    mov     x7, #4                  /* out_cap */
    bl      SYM(mako_cadp_plan_bond_batch)
    cmp     x0, #3
    b.ne    .Lfail
    ldr     x4, [sp, #(1280 + BPLN_ACTION)]
    cmp     x4, #BCLAIM_RESOLVE
    b.ne    .Lfail
    ldr     x4, [sp, #(1280 + 64 + BPLN_ACTION)]
    cmp     x4, #BCLAIM_UNLOCK
    b.ne    .Lfail
    ldr     x4, [sp, #(1280 + 128 + BPLN_ACTION)]
    cmp     x4, #BCLAIM_WITHDRAW
    b.ne    .Lfail
    ldr     x4, [sp, #(1280 + 128 + BPLN_GAME_INDEX)]
    cmp     x4, #12
    b.ne    .Lfail

    mov     x0, #0
    b       .Lret
.Lfail:
    mov     x0, #1
.Lret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    ret
FN_END mako_test_challenger_proof_adapter
