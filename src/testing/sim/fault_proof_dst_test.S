/* Native AArch64 end-to-end fault-proof DST swarm test (honest vs Byzantine disputes). */
#include "mako/abi.inc"
#include "../../proof/challenger/challenger_defs.inc"

FN_BEGIN mako_test_sim_fault_proof_dst
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    /* [sp,#16] = out_winner */

    /* Honest proposer must win against griefing challenger. */
    mov     x0, #7
    mov     x1, #0
    add     x2, sp, #16
    bl      SYM(mako_sim_dispute_round)
    cbnz    x0, .Ltfpd_fail
    ldr     x0, [sp, #16]
    cmp     x0, #FDG_DEFENDER_WINS
    b.ne    .Ltfpd_fail

    /* Honest challenger must defeat Byzantine proposer. */
    mov     x0, #7
    mov     x1, #1
    add     x2, sp, #16
    bl      SYM(mako_sim_dispute_round)
    cbnz    x0, .Ltfpd_fail
    ldr     x0, [sp, #16]
    cmp     x0, #FDG_CHALLENGER_WINS
    b.ne    .Ltfpd_fail

    /* 8-seed swarm verifying both honest and Byzantine outcomes + bond conservation audit. */
    mov     x0, #100
    mov     x1, #8
    bl      SYM(mako_sim_dispute_swarm)
    cbnz    x0, .Ltfpd_fail

    mov     x0, #0
    b       .Ltfpd_done
.Ltfpd_fail:
    mov     x0, #1
.Ltfpd_done:
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_sim_fault_proof_dst
