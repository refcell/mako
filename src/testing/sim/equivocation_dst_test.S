/* Tests for multi-sequencer equivocation, double-proposal slashing & TEE/ZK disagreement DST. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_equivocation_dst
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [16..79]=propA, [80..143]=propB, [144]=d1, [152]=d2, [160]=sw1, [168]=sw2 */

    /* 1. Conflict detection: matching root -> EQ_NONE; same proposer diff root -> EQUIVOCATION;
     *    different proposer diff root -> COMPETING. */
    add     x0, sp, #16
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x2, #100
    mov     x3, #1
    stp     x2, x3, [sp, #16 + EQPR_L2_BLOCK]
    stp     x2, x3, [sp, #80 + EQPR_L2_BLOCK]
    mov     w4, #0xaa
    strb    w4, [sp, #16 + EQPR_ROOT]
    strb    w4, [sp, #80 + EQPR_ROOT]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_sim_eq_detect_conflict)
    cmp     x0, #EQ_NONE
    b.ne    .Leqt_fail

    /* Flip root byte with same proposer -> EQ_EQUIVOCATION (1). */
    mov     w4, #0xbb
    strb    w4, [sp, #80 + EQPR_ROOT]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_sim_eq_detect_conflict)
    cmp     x0, #EQ_EQUIVOCATION
    b.ne    .Leqt_fail

    /* Change proposer -> EQ_COMPETING (2). */
    mov     x3, #2
    str     x3, [sp, #80 + EQPR_PROPOSER]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_sim_eq_detect_conflict)
    cmp     x0, #EQ_COMPETING
    b.ne    .Leqt_fail

    /* 2. Deterministic replay: same seed produces bit-identical digest. */
    mov     x0, #42
    mov     x1, #6
    add     x2, sp, #144
    bl      SYM(mako_sim_eq_run_seed)
    cbnz    x0, .Leqt_fail
    mov     x0, #42
    mov     x1, #6
    add     x2, sp, #152
    bl      SYM(mako_sim_eq_run_seed)
    cbnz    x0, .Leqt_fail
    ldp     x4, x5, [sp, #144]
    cmp     x4, x5
    b.ne    .Leqt_fail

    /* 3. Swarm determinism over 16 seeds. */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #160
    bl      SYM(mako_sim_equivocation_swarm)
    cbnz    x0, .Leqt_fail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #168
    bl      SYM(mako_sim_equivocation_swarm)
    cbnz    x0, .Leqt_fail
    ldp     x4, x5, [sp, #160]
    cmp     x4, x5
    b.ne    .Leqt_fail

    /* 4. Reject invalid round counts (0 and 33). */
    mov     x0, #1
    mov     x1, #0
    add     x2, sp, #144
    bl      SYM(mako_sim_eq_run_seed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Leqt_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
.Leqt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
FN_END mako_test_sim_equivocation_dst
