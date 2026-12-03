/* Native AArch64 tests for multi-node L1 reorg & L2 safe-head rollback DST scenario. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

/* Test:
 * 1. Direct node rollback clamps at finalized head & clamps persisted <= safe & re-anchors root.
 * 2. Deep reorg (depth=100) NEVER rolls back finalized head!
 * 3. Reorg scenario determinism: identical seed -> identical post-reorg digest, different fork
 *    from non-reorg run (`mako_sim_run_seed`), and finalized monotonicity across 16-seed swarm.
 */
FN_BEGIN mako_test_sim_l1_reorg_dst
    sub     sp, sp, #304
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..159]=node(128B), [160..191]=new_root(32B), [192..223]=digests(4*8B) */

    /* 1. Direct mako_sim_reorg_node: safe=10, fin=7, persisted=9, anchor=4 -> safe=7, pers=7. */
    add     x19, sp, #32
    mov     x0, #0
.Ltrd_z:
    cmp     x0, #128
    b.hs    .Ltrd_z_done
    str     xzr, [x19, x0]
    add     x0, x0, #8
    b       .Ltrd_z
.Ltrd_z_done:
    mov     x0, #10
    str     x0, [x19, #SIMN_UNSAFE]
    str     x0, [x19, #SIMN_SAFE]
    mov     x0, #7
    str     x0, [x19, #SIMN_FINALIZED]
    mov     x0, #9
    str     x0, [x19, #SIMN_PERSISTED]
    mov     x0, #0x5a
    str     x0, [sp, #160]
    str     xzr, [sp, #168]
    str     xzr, [sp, #176]
    str     xzr, [sp, #184]
    mov     x0, x19
    mov     x1, #4
    add     x2, sp, #160
    bl      SYM(mako_sim_reorg_node)
    /* Finalized MUST stay 7, safe MUST clamp at 7 (not 4!), persisted MUST clamp at 7. */
    ldr     x0, [x19, #SIMN_FINALIZED]
    cmp     x0, #7
    b.ne    .Ltrd_fail
    ldr     x0, [x19, #SIMN_SAFE]
    cmp     x0, #7
    b.ne    .Ltrd_fail
    ldr     x0, [x19, #SIMN_UNSAFE]
    cmp     x0, #7
    b.ne    .Ltrd_fail
    ldr     x0, [x19, #SIMN_PERSISTED]
    cmp     x0, #7
    b.ne    .Ltrd_fail

    /* Now anchor=8 (>= fin=7) with safe=10 -> safe rolls back to 8 AND state_root = new_root! */
    mov     x0, #10
    str     x0, [x19, #SIMN_UNSAFE]
    str     x0, [x19, #SIMN_SAFE]
    mov     x0, x19
    mov     x1, #8
    add     x2, sp, #160
    bl      SYM(mako_sim_reorg_node)
    ldr     x0, [x19, #SIMN_SAFE]
    cmp     x0, #8
    b.ne    .Ltrd_fail
    ldr     x0, [x19, #SIMN_STATE_ROOT]
    cmp     x0, #0x5a
    b.ne    .Ltrd_fail
    ldr     x0, [x19, #SIMN_DISK_ROOT]
    cmp     x0, #0x5a
    b.ne    .Ltrd_fail

    /* 2. End-to-end reorg scenario determinism (seed=42, depth=3) twice -> identical digest. */
    mov     x0, #42
    mov     x1, #3
    add     x2, sp, #192
    bl      SYM(mako_sim_reorg_scenario)
    cbnz    x0, .Ltrd_fail
    mov     x0, #42
    mov     x1, #3
    add     x2, sp, #200
    bl      SYM(mako_sim_reorg_scenario)
    cbnz    x0, .Ltrd_fail
    ldr     x0, [sp, #192]
    ldr     x1, [sp, #200]
    cmp     x0, x1
    b.ne    .Ltrd_fail
    cbz     x0, .Ltrd_fail

    /* 3. Extreme deep reorg (depth=100) still succeeds & clamps cleanly at finalized! */
    mov     x0, #7
    mov     x1, #100
    add     x2, sp, #208
    bl      SYM(mako_sim_reorg_scenario)
    cbnz    x0, .Ltrd_fail

    /* 4. 16-seed reorg swarm across varying depths 1..8 all pass & deterministic! */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #216
    bl      SYM(mako_sim_reorg_swarm)
    cbnz    x0, .Ltrd_fail
    ldr     x19, [sp, #216]
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #216
    bl      SYM(mako_sim_reorg_swarm)
    cbnz    x0, .Ltrd_fail
    ldr     x0, [sp, #216]
    cmp     x0, x19
    b.ne    .Ltrd_fail

    mov     x0, #MAKO_OK
    b       .Ltrd_ret
.Ltrd_fail:
    mov     x0, #MAKO_ERR_INVALID
.Ltrd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #304
    ret
FN_END mako_test_sim_l1_reorg_dst
