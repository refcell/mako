/* Native AArch64 tests for discrete-event DST simulator, fault injection, and invariants. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

/* Test 1: Same seed produces bit-identical digest; faults, partitions, crashes preserve safety. */
FN_BEGIN mako_test_sim_dst_determinism
    sub     sp, sp, #2880
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     *  [32..191]    MakoSimWorld (160B)
     *  [192..703]   nodes[4] (512B)
     *  [704..4799]  queue[32] (4096B)
     *  [4800..4879] MakoSimNodeIo (80B)
     *  [4880..4887] saved_digest1 */

    /* Run #1 with seed = 42, 4 nodes, 32-msg queue, fault injection enabled. */
    add     x0, sp, #32
    mov     x1, #42
    add     x2, sp, #192
    mov     x3, #4
    add     x4, sp, #704
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    cbnz    x0, .Ltsd_fail

    /* Configure realistic Base L2 faults: 25ms latency, 50ms jitter, 10% drop, 5% crash. */
    add     x0, sp, #32
    movz    x1, #0x5e40
    movk    x1, #0x017d, lsl #16 /* 25_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    movz    x1, #0xbc80
    movk    x1, #0x02fa, lsl #16 /* 50_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MAX_JITTER]
    movz    x1, #0x86a0
    movk    x1, #0x0001, lsl #16 /* 100_000 ppm = 10% drop */
    str     x1, [x0, #SIMW_FAULTS + SIMF_DROP_PPM]
    mov     x1, #50000           /* 50_000 ppm = 5% crash */
    str     x1, [x0, #SIMW_FAULTS + SIMF_CRASH_PPM]

    /* Partition node 0 -> node 3 for first 10 ticks, then heal for 20 ticks! */
    mov     x1, #0
    mov     x2, #3
    mov     x3, #1
    bl      SYM(mako_sim_set_partition)
    add     x0, sp, #32
    mov     x1, #10
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Ltsd_fail
    /* Node 3 must have received 0 msgs while partitioned! */
    add     x1, sp, #192
    ldr     x0, [x1, #(3 * SIMN_SIZE + SIMN_RX_COUNT)]
    cbnz    x0, .Ltsd_fail

    /* Heal partition and run 20 more ticks. */
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #3
    mov     x3, #0
    bl      SYM(mako_sim_set_partition)
    add     x0, sp, #32
    mov     x1, #20
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Ltsd_fail

    /* Save digest from Run #1. */
    ldr     x19, [sp, #32 + SIMW_DIGEST]

    /* Verify IoVtable clock shim matches world->now_ns (30 * 200ms = 6_000_000_000 ns). */
    add     x0, sp, #2752
    add     x1, sp, #32
    mov     x2, #1
    bl      SYM(mako_sim_bind_io)
    add     x0, sp, #2752
    ldr     x1, [x0, #IO_VT_CLOCK_NS]
    ldr     x0, [x0, #IO_VT_CTX]
    blr     x1
    ldr     x2, [sp, #32 + SIMW_NOW_NS]
    cmp     x0, x2
    b.ne    .Ltsd_fail

    /* Run #2 with IDENTICAL seed = 42 and faults -> digest MUST be bit-identical! */
    add     x0, sp, #32
    mov     x1, #42
    add     x2, sp, #192
    mov     x3, #4
    add     x4, sp, #704
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    cbnz    x0, .Ltsd_fail
    add     x0, sp, #32
    movz    x1, #0x5e40
    movk    x1, #0x017d, lsl #16
    str     x1, [x0, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    movz    x1, #0xbc80
    movk    x1, #0x02fa, lsl #16
    str     x1, [x0, #SIMW_FAULTS + SIMF_MAX_JITTER]
    movz    x1, #0x86a0
    movk    x1, #0x0001, lsl #16
    str     x1, [x0, #SIMW_FAULTS + SIMF_DROP_PPM]
    mov     x1, #50000
    str     x1, [x0, #SIMW_FAULTS + SIMF_CRASH_PPM]
    mov     x1, #0
    mov     x2, #3
    mov     x3, #1
    bl      SYM(mako_sim_set_partition)
    add     x0, sp, #32
    mov     x1, #10
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Ltsd_fail
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #3
    mov     x3, #0
    bl      SYM(mako_sim_set_partition)
    add     x0, sp, #32
    mov     x1, #20
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Ltsd_fail

    ldr     x20, [sp, #32 + SIMW_DIGEST]
    cmp     x19, x20
    b.ne    .Ltsd_fail

    /* Invariant oracle MUST catch corrupted finalized > safe! */
    add     x1, sp, #192
    mov     x0, #999
    str     x0, [x1, #SIMN_FINALIZED]
    add     x0, sp, #32
    bl      SYM(mako_sim_check_invariants)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltsd_fail

    /* Fix finalized, corrupt verifier state_root when safe_head matches -> MUST catch! */
    add     x1, sp, #192
    str     xzr, [x1, #SIMN_FINALIZED]
    ldr     x0, [x1, #SIMN_SAFE]
    add     x2, x1, #SIMN_SIZE
    mov     x3, #1
    str     x3, [x2, #SIMN_ALIVE]
    str     x0, [x2, #SIMN_UNSAFE]
    str     x0, [x2, #SIMN_SAFE]
    str     x0, [x2, #SIMN_PERSISTED]
    ldr     x3, [x1, #SIMN_STATE_ROOT]
    eor     x3, x3, #1
    str     x3, [x2, #SIMN_STATE_ROOT]
    add     x0, sp, #32
    bl      SYM(mako_sim_check_invariants)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltsd_fail

    mov     x0, #0
    b       .Ltsd_done
.Ltsd_fail:
    mov     x0, #1
.Ltsd_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2880
    ret
FN_END mako_test_sim_dst_determinism
