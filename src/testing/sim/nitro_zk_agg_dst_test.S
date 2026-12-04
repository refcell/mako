/* Tests for src/testing/sim/nitro_zk_agg_dst.S (Nitro + SP1 Agg + Admin + Anchor DST). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_nitro_zk_agg_dst
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #320
    /* [0..127]=st1, [128..255]=st2, [256]=xor1, [264]=xor2 */

    /* 1. Single seed run (24 epochs) must pass with zero invariant violations */
    mov     x0, #42
    mov     x1, #24
    add     x2, sp, #0
    bl      SYM(mako_sim_agg_run)
    cbnz    x0, .Lfail

    /* Verify epochs==24 and all 3 safety invariants == 0 */
    ldr     x1, [sp, #AGGD_EPOCHS]
    cmp     x1, #24
    b.ne    .Lfail
    ldr     x1, [sp, #AGGD_RANGE_GAPS]
    cbnz    x1, .Lfail
    ldr     x1, [sp, #AGGD_UNHEALTHY_ACCEPTS]
    cbnz    x1, .Lfail
    ldr     x1, [sp, #AGGD_ANCHOR_REGRESS]
    cbnz    x1, .Lfail

    /* Verify live subsystem activity happened (ranges, leases, pauses, anchors) */
    ldr     x1, [sp, #AGGD_RANGES_AGG]
    cbz     x1, .Lfail
    ldr     x1, [sp, #AGGD_ENCLAVE_LEASES]
    cbz     x1, .Lfail
    ldr     x1, [sp, #AGGD_ADMIN_PAUSES]
    cbz     x1, .Lfail
    ldr     x1, [sp, #AGGD_ANCHORS_UPDATED]
    cbz     x1, .Lfail
    ldr     x1, [sp, #AGGD_LAST_ANCHOR_BLK]
    cbz     x1, .Lfail

    /* 2. Determinism: same seed produces identical digest and counters */
    mov     x0, #42
    mov     x1, #24
    add     x2, sp, #128
    bl      SYM(mako_sim_agg_run)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #AGGD_DIGEST]
    ldr     x2, [sp, #(128 + AGGD_DIGEST)]
    cmp     x1, x2
    b.ne    .Lfail

    /* 3. Different seed produces different digest */
    mov     x0, #99
    mov     x1, #24
    add     x2, sp, #128
    bl      SYM(mako_sim_agg_run)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #AGGD_DIGEST]
    ldr     x2, [sp, #(128 + AGGD_DIGEST)]
    cmp     x1, x2
    b.eq    .Lfail

    /* 4. 16-seed swarm determinism + nonzero digest */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #256
    bl      SYM(mako_sim_agg_swarm)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #256]
    cbz     x1, .Lfail

    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #264
    bl      SYM(mako_sim_agg_swarm)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #256]
    ldr     x2, [sp, #264]
    cmp     x1, x2
    b.ne    .Lfail

    mov     x0, #MAKO_OK
    b       .Ldone
.Lfail:
    mov     x0, #MAKO_ERR_INVALID
.Ldone:
    add     sp, sp, #320
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_sim_nitro_zk_agg_dst
