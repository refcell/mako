/* Tests for src/testing/sim/zk_worker_dst.S (multi-worker crash/timeout recovery,
 * corrupted receipt rejection, EIP-1559 RBF fee bumps, bond conservation, determinism). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_zk_worker_dst
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..159]=st1(128B), [160..287]=st2(128B), [288]=d1, [296]=d2, [304]=v2def */

    /* 1. Reject 0 or >64 jobs. */
    mov     x0, #1
    mov     x1, #0
    add     x2, sp, #32
    bl      SYM(mako_sim_zkworker_run)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltz_fail

    /* 2. Run 32 deterministic jobs on seed=42; assert all invariants + fault coverage. */
    mov     x0, #42
    mov     x1, #32
    add     x2, sp, #32
    bl      SYM(mako_sim_zkworker_run)
    cbnz    x0, .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_JOBS_RUN]
    cmp     x1, #32
    b.ne    .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_JOBS_OK]
    cmp     x1, #32
    b.ne    .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_BONDS]
    cmp     x1, #32
    b.ne    .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_BAD_ACC]
    cbnz    x1, .Ltz_fail
    /* Ensure crashes, timeouts, fee bumps, and reverts all exercised across 32 jobs. */
    ldr     x1, [sp, #32 + ZKP_CRASHES]
    cbz     x1, .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_TIMEOUTS]
    cbz     x1, .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_FEE_BUMPS]
    cbz     x1, .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_REV_ADV]
    cbz     x1, .Ltz_fail

    /* 3. Strict bit-exact determinism across repeated runs with identical seed. */
    mov     x0, #42
    mov     x1, #32
    add     x2, sp, #160
    bl      SYM(mako_sim_zkworker_run)
    cbnz    x0, .Ltz_fail
    ldr     x1, [sp, #32 + ZKP_DIGEST]
    ldr     x2, [sp, #160 + ZKP_DIGEST]
    cmp     x1, x2
    b.ne    .Ltz_fail

    /* 4. Swarm of 16 seeds is deterministic and passes CLI mode 9 parsing. */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #288
    bl      SYM(mako_sim_zkworker_swarm)
    cbnz    x0, .Ltz_fail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #296
    bl      SYM(mako_sim_zkworker_swarm)
    cbnz    x0, .Ltz_fail
    ldr     x1, [sp, #288]
    ldr     x2, [sp, #296]
    cmp     x1, x2
    b.ne    .Ltz_fail
    mov     x0, #122                    /* 'z' -> mode 9 */
    add     x1, sp, #304
    mov     x2, #107                    /* 'k' */
    bl      SYM(mako_sim_parse_mode)
    cmp     x0, #9
    b.ne    .Ltz_fail

    mov     x0, #0
    b       .Ltz_ret
.Ltz_fail:
    mov     x0, #1
.Ltz_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_sim_zk_worker_dst
