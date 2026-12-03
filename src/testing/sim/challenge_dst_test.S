/* Multi-game Proposer + Challenger Scanner + DelayedWETH DST tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

.text
.p2align 2

/* i64 mako_test_sim_challenge_dst(void) -> 0 on pass. */
FN_BEGIN mako_test_sim_challenge_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=dig1, [sp,#40]=dig2 */

    /* 1. Single seed determinism: same seed yields identical non-zero digest. */
    mov     x0, #42
    mov     x1, #12
    add     x2, sp, #32
    bl      SYM(mako_sim_challenge_scenario)
    cbnz    x0, .Lcht_fail
    mov     x0, #42
    mov     x1, #12
    add     x2, sp, #40
    bl      SYM(mako_sim_challenge_scenario)
    cbnz    x0, .Lcht_fail
    ldr     x19, [sp, #32]
    ldr     x20, [sp, #40]
    cmp     x19, x20
    b.ne    .Lcht_fail
    cbz     x19, .Lcht_fail

    /* 2. Reject epochs > 64 cleanly. */
    mov     x0, #1
    mov     x1, #65
    add     x2, sp, #32
    bl      SYM(mako_sim_challenge_scenario)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcht_fail

    /* 3. 16-seed swarm (512 dispute games across 128 L1 hold-period epochs):
     * verifies zero bad finalizations, 100% bond conservation, & determinism. */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #32
    bl      SYM(mako_sim_challenge_swarm)
    cbnz    x0, .Lcht_fail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #40
    bl      SYM(mako_sim_challenge_swarm)
    cbnz    x0, .Lcht_fail
    ldr     x19, [sp, #32]
    ldr     x20, [sp, #40]
    cmp     x19, x20
    b.ne    .Lcht_fail

    mov     x0, #0
    b       .Lcht_ret
.Lcht_fail:
    mov     x0, #1
.Lcht_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_sim_challenge_dst
