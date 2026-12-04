/* Unit and deterministic swarm tests for src/testing/sim/proposer_pipeline_dst.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_proposer_pipeline_dst
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..159]=st1(128B), [160..287]=st2(128B), [288]=dig1, [296]=dig2, [304]=v2def */

    /* 1. Single-seed 32-round pipeline run succeeds with 0 skipped & 0 bond leak. */
    mov     x0, #42
    mov     x1, #32
    add     x2, sp, #32
    bl      SYM(mako_sim_pipeline_run)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #32 + PIPED_ROUNDS]
    cmp     x1, #32
    b.ne    .Lfail
    ldr     x1, [sp, #32 + PIPED_DISPATCHED]
    cbz     x1, .Lfail
    ldr     x1, [sp, #32 + PIPED_COLLECTED]
    cbz     x1, .Lfail
    ldr     x2, [sp, #32 + PIPED_LAST_CHECKPOINT]
    mov     x3, #PIPED_INTERVAL_STEP
    mul     x4, x1, x3
    cmp     x2, x4                  /* exact contiguity: last_checkpoint == collected * 100 */
    b.ne    .Lfail
    ldr     x1, [sp, #32 + PIPED_SKIPPED_COUNT]
    cbnz    x1, .Lfail
    ldr     x1, [sp, #32 + PIPED_BOND_LEAK]
    cbnz    x1, .Lfail
    ldr     x1, [sp, #32 + PIPED_DISPUTES_WON]
    cbz     x1, .Lfail
    ldr     x1, [sp, #32 + PIPED_BONDS_WITHDRAWN]
    cbz     x1, .Lfail

    /* 2. Exact bit-for-bit determinism across repeated runs with same seed. */
    mov     x0, #42
    mov     x1, #32
    add     x2, sp, #160
    bl      SYM(mako_sim_pipeline_run)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #32 + PIPED_DIGEST]
    ldr     x2, [sp, #160 + PIPED_DIGEST]
    cmp     x1, x2
    b.ne    .Lfail

    /* 3. Distinct seed produces distinct state commitment. */
    mov     x0, #43
    mov     x1, #32
    add     x2, sp, #160
    bl      SYM(mako_sim_pipeline_run)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #32 + PIPED_DIGEST]
    ldr     x2, [sp, #160 + PIPED_DIGEST]
    cmp     x1, x2
    b.eq    .Lfail

    /* 4. Deterministic 16-seed swarm matches across two runs. */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #288
    bl      SYM(mako_sim_pipeline_swarm)
    cbnz    x0, .Lfail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #296
    bl      SYM(mako_sim_pipeline_swarm)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #288]
    ldr     x2, [sp, #296]
    cmp     x1, x2
    b.ne    .Lfail

    /* 5. CLI mode parser distinguishes 'pipeline' (mode 11) from 'partition' (mode 5). */
    mov     x0, #112                /* 'p' */
    add     x1, sp, #304
    mov     x2, #105                /* 'i' -> pipeline */
    mov     x3, #112                /* 'p' */
    bl      SYM(mako_sim_parse_mode)
    cmp     x0, #11
    b.ne    .Lfail
    ldr     x1, [sp, #304]
    cmp     x1, #8
    b.ne    .Lfail

    mov     x0, #112                /* 'p' */
    add     x1, sp, #304
    mov     x2, #97                 /* 'a' -> partition */
    mov     x3, #114                /* 'r' */
    bl      SYM(mako_sim_parse_mode)
    cmp     x0, #5
    b.ne    .Lfail

    mov     x0, #MAKO_OK
    b       .Ldone
.Lfail:
    mov     x0, #MAKO_ERR_INVALID
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_sim_proposer_pipeline_dst
