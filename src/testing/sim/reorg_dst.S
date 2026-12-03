/* Multi-node L1 reorg & L2 safe-head rollback DST scenario with finalized immutability. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

/* i64 mako_sim_flush_queue(MakoSimWorld *w) -> 0 / MAKO_ERR_INVALID.
 * Clears all in-flight network frames so orphaned pre-reorg gossip cannot corrupt recovery. */
FN_BEGIN mako_sim_flush_queue
    ldr     x1, [x0, #SIMW_QUEUE]
    ldr     x2, [x0, #SIMW_QUEUE_CAP]
    cmp     x2, #64
    b.hi    .Lsfq_bad
    mov     x3, #0
.Lsfq_loop:
    cmp     x3, x2
    b.hs    .Lsfq_ok
    add     x4, x1, x3, lsl #7
    str     xzr, [x4, #SIMM_IN_USE]
    add     x3, x3, #1
    b       .Lsfq_loop
.Lsfq_ok:
    mov     x0, #MAKO_OK
    ret
.Lsfq_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_flush_queue

/* void mako_sim_reorg_node(MakoSimNode *node, u64 anchor, const u8 new_root[32]).
 * Rolls back node's safe/unsafe heads to max(finalized, min(safe, anchor)), clamps persisted
 * to new_safe, preserves finalized immutability, and re-anchors root when safe == anchor. */
FN_BEGIN mako_sim_reorg_node
    ldr     x3, [x0, #SIMN_FINALIZED]
    ldp     x7, x8, [x2, #0]
    ldp     x9, x10, [x2, #16]
    ldr     x4, [x0, #SIMN_SAFE]
    ldr     x5, [x0, #SIMN_PERSISTED]
    cmp     x4, x1
    csel    x6, x4, x1, ls              /* target = min(safe, anchor) */
    cmp     x6, x3
    csel    x6, x6, x3, hs              /* new_safe = max(finalized, target) */
    cmp     x5, x6
    csel    x5, x5, x6, ls              /* new_pers = min(persisted, new_safe) */
    str     x6, [x0, #SIMN_UNSAFE]
    str     x6, [x0, #SIMN_SAFE]
    str     x5, [x0, #SIMN_PERSISTED]
    cmp     x6, x1
    b.ne    .Lsrn_done
    stp     x7, x8, [x0, #SIMN_STATE_ROOT]
    stp     x9, x10, [x0, #SIMN_STATE_ROOT + 16]
    stp     x7, x8, [x0, #SIMN_DISK_ROOT]
    stp     x9, x10, [x0, #SIMN_DISK_ROOT + 16]
.Lsrn_done:
    ret
FN_END mako_sim_reorg_node

/* i64 mako_sim_inject_l1_reorg(MakoSimWorld *w, u64 reorg_depth, u64 fork_tag) -> 0 / ERR.
 * Injects an L1 reorg of depth `reorg_depth`, clamping every node's safe/unsafe rollback at
 * its finalized head, deriving a fresh canonical fork root, and flushing stale queue msgs. */
FN_BEGIN mako_sim_inject_l1_reorg
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..95] = reorg_root[32] */
    mov     x19, x0                     /* world */
    cbz     x1, .Lsir_bad
    ldr     x20, [x19, #SIMW_NODE_CNT]
    cmp     x20, #2
    b.lo    .Lsir_bad
    cmp     x20, #SIM_MAX_NODES
    b.hi    .Lsir_bad
    ldr     x21, [x19, #SIMW_NODES]     /* nodes base */
    ldr     x3, [x21, #SIMN_SAFE]
    ldr     x4, [x21, #SIMN_FINALIZED]
    cmp     x3, x1
    sub     x5, x3, x1
    csel    x5, x5, xzr, hs             /* saturating seq_safe - reorg_depth */
    cmp     x5, x4
    csel    x22, x5, x4, hs             /* anchor = max(seq_fin, seq_safe - depth) */
    mov     x23, x2                     /* fork_tag */
    add     x0, sp, #64                 /* reorg_root */
    add     x1, x21, #SIMN_STATE_ROOT
    eor     x2, x22, x23
    bl      SYM(mako_sim_chain_root)
    mov     x24, #0                     /* i = 0 */
.Lsir_loop:
    cmp     x24, x20
    b.hs    .Lsir_flush
    add     x0, x21, x24, lsl #7
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_sim_reorg_node)
    add     x24, x24, #1
    b       .Lsir_loop
.Lsir_flush:
    mov     x0, x19
    bl      SYM(mako_sim_flush_queue)
    cbnz    x0, .Lsir_bad
    ldr     x1, [x19, #SIMW_DIGEST]
    eor     x1, x1, x22
    eor     x1, x1, x23, lsl #13
    mov     x2, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x1, [x2, #SIMW_DIGEST]
    mov     x0, #MAKO_OK
    ret
.Lsir_bad:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sim_inject_l1_reorg

/* i64 mako_sim_check_reorg_finalized(const MakoSimWorld *w, const u64 *pre_fin, u64 cnt) -> 0/ERR.
 * Checks full DST safety invariants plus finalized-head monotonicity against pre-reorg snapshot. */
FN_BEGIN mako_sim_check_reorg_finalized
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* world */
    mov     x20, x1                     /* pre_fin[] */
    mov     x21, x2                     /* cnt */
    ldr     x3, [x19, #SIMW_NODE_CNT]
    cmp     x3, x21
    b.ne    .Lscrf_bad
    cmp     x21, #2
    b.lo    .Lscrf_bad
    cmp     x21, #SIM_MAX_NODES
    b.hi    .Lscrf_bad
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Lscrf_bad
    ldr     x1, [x19, #SIMW_NODES]
    mov     x2, #0
.Lscrf_loop:
    cmp     x2, x21
    b.hs    .Lscrf_ok
    add     x3, x1, x2, lsl #7
    ldr     x4, [x3, #SIMN_FINALIZED]
    ldr     x5, [x3, #SIMN_SAFE]
    ldr     x6, [x20, x2, lsl #3]       /* pre_fin[i] */
    cmp     x4, x6
    b.lo    .Lscrf_bad
    cmp     x5, x6
    b.lo    .Lscrf_bad
    add     x2, x2, #1
    b       .Lscrf_loop
.Lscrf_ok:
    mov     x0, #MAKO_OK
    b       .Lscrf_ret
.Lscrf_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lscrf_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_check_reorg_finalized

/* i64 mako_sim_reorg_scenario(u64 seed, u64 reorg_depth, u64 *out_digest) -> 0 / ERR.
 * Runs 16 pre-reorg slots -> snapshots finalized heads -> injects L1 reorg -> checks finalized
 * immutability -> runs 24 post-reorg slots -> verifies convergence on new canonical L1 fork. */
FN_BEGIN mako_sim_reorg_scenario
    sub     sp, sp, #2880
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=pre_fin[4](32B), [80..239]=world(160B),
     * [240..751]=nodes[4](512B), [752..2799]=queue[16](2048B) */
    mov     x19, x0                     /* seed */
    mov     x20, x1                     /* reorg_depth */
    mov     x21, x2                     /* out_digest */
    cmp     x20, #0
    mov     x3, #1
    csel    x20, x3, x20, eq            /* clamp depth >= 1 */
    add     x0, sp, #80
    mov     x1, x19
    add     x2, sp, #240
    mov     x3, #4
    add     x4, sp, #752
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    cbnz    x0, .Lsrs2_ret
    /* Configure realistic fault profile: 15ms lat, 30ms jitter, 5% drop, 2% crash. */
    add     x0, sp, #80
    movz    x1, #0xe1c0
    movk    x1, #0x00e4, lsl #16        /* 15_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    movz    x1, #0xc380
    movk    x1, #0x01c9, lsl #16        /* 30_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MAX_JITTER]
    mov     x1, #50000
    str     x1, [x0, #SIMW_FAULTS + SIMF_DROP_PPM]
    mov     x1, #20000
    str     x1, [x0, #SIMW_FAULTS + SIMF_CRASH_PPM]
    /* Phase 1: 16 pre-reorg 200ms slots. */
    mov     x1, #16
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Lsrs2_ret
    /* Snapshot pre_fin[0..3]. */
    ldr     x2, [sp, #240 + 0 * 128 + SIMN_FINALIZED]
    ldr     x3, [sp, #240 + 1 * 128 + SIMN_FINALIZED]
    stp     x2, x3, [sp, #48]
    ldr     x2, [sp, #240 + 2 * 128 + SIMN_FINALIZED]
    ldr     x3, [sp, #240 + 3 * 128 + SIMN_FINALIZED]
    stp     x2, x3, [sp, #64]
    /* Phase 2: inject L1 reorg with deterministic fork tag. */
    add     x0, sp, #80
    mov     x1, x20
    movz    x2, #0x4f52
    movk    x2, #0x5245, lsl #16
    eor     x2, x2, x19
    bl      SYM(mako_sim_inject_l1_reorg)
    cbnz    x0, .Lsrs2_ret
    /* Phase 3: verify finalized immutability & safe <= unsafe right after rollback. */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #4
    bl      SYM(mako_sim_check_reorg_finalized)
    cbnz    x0, .Lsrs2_ret
    /* Phase 4: 24 post-reorg slots on the new canonical L1 fork. */
    add     x0, sp, #80
    mov     x1, #24
    bl      SYM(mako_sim_run_scenario)
    cbnz    x0, .Lsrs2_ret
    /* Phase 5: final post-convergence invariant + finalized monotonicity check. */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #4
    bl      SYM(mako_sim_check_reorg_finalized)
    cbnz    x0, .Lsrs2_ret
    ldr     x1, [sp, #80 + SIMW_DIGEST]
    str     x1, [x21]
    mov     x0, #MAKO_OK
.Lsrs2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2880
    ret
FN_END mako_sim_reorg_scenario

/* i64 mako_sim_reorg_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR.
 * Runs `count` seeded L1-reorg DST scenarios across varying reorg depths 1..8. */
FN_BEGIN mako_sim_reorg_swarm
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cur_digest */
    mov     x19, x0                     /* cur_seed */
    mov     x3, #10000
    cmp     x1, x3
    csel    x20, x1, x3, ls             /* remaining */
    mov     x21, x2                     /* out_xor_digest */
    mov     x22, #0                     /* xor_acc */
.Lsrsw2_loop:
    cbz     x20, .Lsrsw2_ok
    sub     x20, x20, #1
    mov     x0, x19
    and     x1, x19, #7
    add     x1, x1, #1                  /* depth = 1..8 */
    add     x2, sp, #48
    bl      SYM(mako_sim_reorg_scenario)
    cbnz    x0, .Lsrsw2_ret
    ldr     x1, [sp, #48]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lsrsw2_loop
.Lsrsw2_ok:
    mov     x0, #MAKO_OK
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    ret
.Lsrsw2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_reorg_swarm
