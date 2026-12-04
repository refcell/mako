/* Tests for challenger dispute-attempt lifecycle manager, bond-claim classifier,
 * and bounded FIFO ignored-games ring buffer (src/proof/challenger/driver.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "challenger_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_challenger_driver
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..111]=attempt, [sp,#112..135]=ring[3], [sp,#136]=len, [sp,#144]=head */

    /* 1. Reject TEE targeting challenge(), accept TEE nullify with ZK challenge fallback. */
    add     x0, sp, #48
    mov     x1, #100
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_CHALLENGE
    mov     x4, #1000
    mov     x5, #(DA_FLG_HAS_ZK_FALLBACK | DA_FLG_FB_CHALLENGE)
    bl      SYM(mako_cdrv_attempt_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcd_fail

    add     x0, sp, #48
    mov     x1, #100
    mov     x2, #DSRC_TEE
    mov     x3, #DINT_NULLIFY
    mov     x4, #1000
    mov     x5, #(DA_FLG_HAS_ZK_FALLBACK | DA_FLG_FB_CHALLENGE)
    bl      SYM(mako_cdrv_attempt_init)
    cbnz    x0, .Ltcd_fail

    /* 2. Tick 1: need() -> POLL_PROVER once, second need() -> IDLE. */
    add     x0, sp, #48
    mov     x1, #1050
    mov     x2, #60
    bl      SYM(mako_cdrv_attempt_need)
    cmp     x0, #DACT_POLL_PROVER
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #1060                       /* inclusive limit: 60 <= 60 */
    mov     x2, #60
    bl      SYM(mako_cdrv_attempt_need)
    cmp     x0, #DACT_IDLE
    b.ne    .Ltcd_fail

    /* 3. Prover ready -> CHECK_CHAIN -> SUBMIT -> TEE transient retries -> ZK fallback! */
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_cdrv_apply_prover)
    cmp     x0, #DACT_CHECK_CHAIN
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #FDG_IN_PROGRESS
    mov     x2, #1                          /* tee_present */
    mov     x3, #0                          /* zk_present */
    mov     x4, #3
    bl      SYM(mako_cdrv_apply_chain)
    cmp     x0, #DACT_SUBMIT
    b.ne    .Ltcd_fail

    /* Two generic TEE retries (limit=1): 1st stays IDLE, 2nd falls back to ZK challenge(). */
    add     x0, sp, #48
    mov     x1, #DREV_TRANSIENT
    mov     x2, #1
    bl      SYM(mako_cdrv_apply_submit)
    cmp     x0, #DACT_IDLE
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #DREV_TRANSIENT
    mov     x2, #1
    bl      SYM(mako_cdrv_apply_submit)
    cmp     x0, #DACT_REPROVE
    b.ne    .Ltcd_fail
    ldr     x9, [sp, #(48 + DATT_SOURCE)]
    ldr     x10, [sp, #(48 + DATT_INTENT)]
    cmp     x9, #DSRC_ZK
    b.ne    .Ltcd_fail
    cmp     x10, #DINT_CHALLENGE
    b.ne    .Ltcd_fail

    /* 4. Start reprove, timeout at now=2100 (> 2000+60), retry ZK, then ZK InvalidProof->IGNORE. */
    add     x0, sp, #48
    mov     x1, #1
    mov     x2, #2000
    mov     x3, #3
    bl      SYM(mako_cdrv_apply_reprove_started)
    cmp     x0, #DACT_IDLE
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #2061
    mov     x2, #60
    bl      SYM(mako_cdrv_attempt_need)
    cmp     x0, #DACT_CHECK_CHAIN
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #FDG_IN_PROGRESS
    mov     x2, #1
    mov     x3, #0
    mov     x4, #3
    bl      SYM(mako_cdrv_apply_chain)
    cmp     x0, #DACT_REPROVE
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #1
    mov     x2, #2100
    mov     x3, #3
    bl      SYM(mako_cdrv_apply_reprove_started)
    cbnz    x0, .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #1
    bl      SYM(mako_cdrv_apply_prover)
    cmp     x0, #DACT_CHECK_CHAIN
    b.ne    .Ltcd_fail
    add     x0, sp, #48
    mov     x1, #DREV_INVALID_PROOF
    mov     x2, #1
    bl      SYM(mako_cdrv_apply_submit)
    cmp     x0, #DACT_IGNORE
    b.ne    .Ltcd_fail

    /* 5. Bond classifier: resolve, unlock, held, withdraw, non-owner. */
    mov     x0, #FDG_IN_PROGRESS
    mov     x1, #1
    mov     x2, #0
    mov     x3, #0
    mov     x4, #500
    movz    x5, #0x5180
    movk    x5, #0x1, lsl #16
    mov     x6, #1
    bl      SYM(mako_cdrv_bond_classify)
    cmp     x0, #BCLAIM_RESOLVE
    b.ne    .Ltcd_fail

    mov     x0, #FDG_CHALLENGER_WINS
    mov     x1, #1
    mov     x2, #1000
    mov     x3, #0
    mov     x4, #500
    movz    x5, #0x5180
    movk    x5, #0x1, lsl #16
    mov     x6, #0
    bl      SYM(mako_cdrv_bond_classify)
    cmp     x0, #BCLAIM_UNLOCK
    b.ne    .Ltcd_fail

    mov     x0, #FDG_CHALLENGER_WINS
    mov     x1, #1
    mov     x2, #1000
    mov     x3, #500
    movz    x4, #0x5373
    movk    x4, #0x1, lsl #16
    movz    x5, #0x5180
    movk    x5, #0x1, lsl #16
    mov     x6, #0
    bl      SYM(mako_cdrv_bond_classify)
    cmp     x0, #BCLAIM_NONE
    b.ne    .Ltcd_fail

    mov     x0, #FDG_CHALLENGER_WINS
    mov     x1, #1
    mov     x2, #1000
    mov     x3, #500
    movz    x4, #0x5374
    movk    x4, #0x1, lsl #16
    movz    x5, #0x5180
    movk    x5, #0x1, lsl #16
    mov     x6, #0
    bl      SYM(mako_cdrv_bond_classify)
    cmp     x0, #BCLAIM_WITHDRAW
    b.ne    .Ltcd_fail

    /* 6. Bounded FIFO ignored ring (cap=3): insert 10,20,30, dup 20->0, evict 10 with 40->2. */
    str     xzr, [sp, #136]
    str     xzr, [sp, #144]
    mov     x19, #10
.Ltcd_rins:
    add     x0, sp, #112
    mov     x1, #3
    add     x2, sp, #136
    add     x3, sp, #144
    mov     x4, x19
    bl      SYM(mako_cdrv_ignored_ring_add)
    cmp     x0, #1
    b.ne    .Ltcd_fail
    add     x19, x19, #10
    cmp     x19, #30
    b.ls    .Ltcd_rins

    add     x0, sp, #112
    mov     x1, #3
    add     x2, sp, #136
    add     x3, sp, #144
    mov     x4, #20
    bl      SYM(mako_cdrv_ignored_ring_add)
    cbnz    x0, .Ltcd_fail

    add     x0, sp, #112
    mov     x1, #3
    add     x2, sp, #136
    add     x3, sp, #144
    mov     x4, #40
    bl      SYM(mako_cdrv_ignored_ring_add)
    cmp     x0, #2
    b.ne    .Ltcd_fail
    ldr     x9, [sp, #112]
    cmp     x9, #40
    b.ne    .Ltcd_fail
    ldr     x10, [sp, #144]
    cmp     x10, #1
    b.ne    .Ltcd_fail

    mov     x0, #0
    b       .Ltcd_out
.Ltcd_fail:
    mov     x0, #1
.Ltcd_out:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_challenger_driver
