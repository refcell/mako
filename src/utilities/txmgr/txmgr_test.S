/* Native AArch64 tests for L1 tx-manager fees, NonceState, and SendState. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "txmgr_defs.inc"

.text

FN_BEGIN mako_test_txmgr_fees_nonce_send
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [sp+16..183]  = MakoNonceState (168B)
     * [sp+192..519] = MakoSendState  (328B)
     * [sp+528..543] = out_pair[2]    (16B)
     * [sp+544..551] = out_nonce      (8B)
     * [sp+560..591] = hashA (32B) */

    /* 1. FeeCalculator: calc_gas_fee_cap(100, 10) == 210; base_fee_from_caps(210, 10) == 100 */
    mov     x0, #100
    mov     x1, #10
    bl      SYM(mako_txm_calc_gas_fee_cap)
    cmp     x0, #210
    b.ne    .Ltt_fail
    mov     x1, #10
    bl      SYM(mako_txm_base_fee_from_caps)
    cmp     x0, #100
    b.ne    .Ltt_fail

    /* 2. Geth replacement threshold: reg 100->110, reg 5->6 (min +1), blob 100->200 */
    mov     x0, #100
    mov     x1, #0
    bl      SYM(mako_txm_calc_threshold)
    cmp     x0, #110
    b.ne    .Ltt_fail
    mov     x0, #5
    mov     x1, #0
    bl      SYM(mako_txm_calc_threshold)
    cmp     x0, #6
    b.ne    .Ltt_fail
    mov     x0, #100
    mov     x1, #1
    bl      SYM(mako_txm_calc_threshold)
    cmp     x0, #200
    b.ne    .Ltt_fail

    /* 3. update_fees: old=(100, 300), new_tip=50, new_base=50, regular -> tip=110, cap=330 */
    mov     x0, #100
    mov     x1, #300
    mov     x2, #50
    mov     x3, #50
    mov     x4, #0
    add     x5, sp, #528
    bl      SYM(mako_txm_update_fees)
    add     x10, sp, #528
    ldp     x8, x9, [x10, #0]
    cmp     x8, #110
    b.ne    .Ltt_fail
    cmp     x9, #330
    b.ne    .Ltt_fail

    /* 4. check_limits: below threshold skips; above ceiling overflows */
    mov     x0, #999
    mov     x1, #50
    mov     x2, #2
    mov     x3, #100                    /* suggested(50) < threshold(100) -> OK */
    bl      SYM(mako_txm_check_limits)
    cbnz    x0, .Ltt_fail
    mov     x0, #201
    mov     x1, #100
    mov     x2, #2
    mov     x3, #100                    /* 201 > 2*100 -> OVERFLOW */
    bl      SYM(mako_txm_check_limits)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltt_fail

    /* 5. NonceState: init -> alloc miss -> seed(10, gen=0) -> alloc 10,11 -> return 11,9 */
    add     x0, sp, #16
    bl      SYM(mako_txm_nonce_init)
    add     x0, sp, #16
    add     x1, sp, #544
    bl      SYM(mako_txm_nonce_alloc)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltt_fail
    add     x0, sp, #16
    mov     x1, #10
    mov     x2, #0
    bl      SYM(mako_txm_nonce_seed)
    cbnz    x0, .Ltt_fail
    add     x0, sp, #16
    add     x1, sp, #544
    bl      SYM(mako_txm_nonce_alloc)
    cbnz    x0, .Ltt_fail
    ldr     x8, [sp, #544]
    cmp     x8, #10
    b.ne    .Ltt_fail
    add     x0, sp, #16
    add     x1, sp, #544
    bl      SYM(mako_txm_nonce_alloc)
    cbnz    x0, .Ltt_fail
    ldr     x8, [sp, #544]
    cmp     x8, #11
    b.ne    .Ltt_fail
    /* Return 11 and 9 (out of order); alloc must pop 9 first, then reset & seed(11, gen=1) */
    add     x0, sp, #16
    mov     x1, #11
    bl      SYM(mako_txm_nonce_return)
    cbnz    x0, .Ltt_fail
    add     x0, sp, #16
    mov     x1, #9
    bl      SYM(mako_txm_nonce_return)
    cbnz    x0, .Ltt_fail
    /* Reset bumps gen to 1; stale seed with gen=0 must fail! */
    add     x0, sp, #16
    bl      SYM(mako_txm_nonce_reset)
    add     x0, sp, #16
    mov     x1, #10
    mov     x2, #0
    bl      SYM(mako_txm_nonce_seed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltt_fail
    /* Seed with chain_nonce=10, gen=1 prunes 9 (< 10), keeps 11; alloc pops 11, then 12 (hw!) */
    add     x0, sp, #16
    mov     x1, #10
    mov     x2, #1
    bl      SYM(mako_txm_nonce_seed)
    cbnz    x0, .Ltt_fail
    add     x0, sp, #16
    add     x1, sp, #544
    bl      SYM(mako_txm_nonce_alloc)
    cbnz    x0, .Ltt_fail
    ldr     x8, [sp, #544]
    cmp     x8, #11
    b.ne    .Ltt_fail
    add     x0, sp, #16
    add     x1, sp, #544
    bl      SYM(mako_txm_nonce_alloc)
    cbnz    x0, .Ltt_fail
    ldr     x8, [sp, #544]
    cmp     x8, #12                     /* high_water skipped stale chain_nonce=10! */
    b.ne    .Ltt_fail

    /* 6. SendState: reject 0; unpub+NTL->abort; pub+NTL<3->ok; reorg resets NTL */
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_txm_send_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltt_fail
    add     x0, sp, #192
    mov     x1, #3
    bl      SYM(mako_txm_send_init)
    cbnz    x0, .Ltt_fail
    add     x0, sp, #192
    bl      SYM(mako_txm_send_on_ntl)
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_txm_send_critical_err)
    cmp     x0, #TXM_CRIT_NONCE_TOO_LOW /* unpublished + 1 NTL -> immediate abort */
    b.ne    .Ltt_fail
    /* Mark published -> 1 NTL < 3 -> NONE */
    mov     x8, #1
    str     x8, [sp, #(192 + TXM_SS_HAS_PUB)]
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_txm_send_critical_err)
    cmp     x0, #TXM_CRIT_NONE
    b.ne    .Ltt_fail
    /* 2 more NTL -> 3 >= 3 -> abort unless mined */
    add     x0, sp, #192
    bl      SYM(mako_txm_send_on_ntl)
    add     x0, sp, #192
    bl      SYM(mako_txm_send_on_ntl)
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_txm_send_critical_err)
    cmp     x0, #TXM_CRIT_NONCE_TOO_LOW
    b.ne    .Ltt_fail
    /* Mine hashA -> critical_err becomes NONE */
    mov     x8, #0x42
    add     x10, sp, #560
    stp     x8, xzr, [x10, #0]
    stp     xzr, xzr, [x10, #16]
    add     x0, sp, #192
    add     x1, sp, #560
    bl      SYM(mako_txm_send_tx_mined)
    cbnz    x0, .Ltt_fail
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_txm_send_critical_err)
    cmp     x0, #TXM_CRIT_NONE
    b.ne    .Ltt_fail
    /* Reorg removes hashA -> mined_len=0 -> NTL count resets to 0 -> NONE! */
    add     x0, sp, #192
    add     x1, sp, #560
    bl      SYM(mako_txm_send_tx_not_mined)
    cmp     x0, #1
    b.ne    .Ltt_fail
    ldr     x8, [sp, #(192 + TXM_SS_NTL_CNT)]
    cbnz    x8, .Ltt_fail

    /* 7. Unpublished + expired mempool deadline -> MEMPOOL_EXPIRED */
    str     xzr, [sp, #(192 + TXM_SS_HAS_PUB)]
    mov     x8, #1
    str     x8, [sp, #(192 + TXM_SS_HAS_DEADLINE)]
    mov     x8, #500
    str     x8, [sp, #(192 + TXM_SS_DEADLINE_NS)]
    add     x0, sp, #192
    mov     x1, #500
    bl      SYM(mako_txm_send_critical_err)
    cmp     x0, #TXM_CRIT_MEMPOOL_EXPIRED
    b.ne    .Ltt_fail

    mov     x0, #0
    b       .Ltt_ret
.Ltt_fail:
    mov     x0, #1
.Ltt_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_test_txmgr_fees_nonce_send
