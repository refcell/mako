/* Unit + determinism + swarm tests for registrar_dst.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "sim_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_sim_registrar_dst
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..159]=st1(128B), [160..287]=st2(128B), [288]=xor1, [296]=xor2 */

    /* 1. Single seed run (32 rounds) passes with revoked_final == 0. */
    add     x0, sp, #32
    mov     x1, #42
    mov     x2, #32
    bl      SYM(mako_sim_registrar_run)
    cbnz    x0, .Lrdt_fail
    ldr     x1, [sp, #32 + REGD_ROUNDS]
    cmp     x1, #32
    b.ne    .Lrdt_fail
    ldr     x2, [sp, #32 + REGD_REVOKED_FINAL]
    cbnz    x2, .Lrdt_fail
    ldr     x3, [sp, #32 + REGD_CRL_REVOKES]
    cbz     x3, .Lrdt_fail
    ldr     x4, [sp, #32 + REGD_PROOFS_PURGED]
    cmp     x4, x3
    b.ne    .Lrdt_fail
    ldr     x5, [sp, #32 + REGD_CACHE_REORGS]
    cbz     x5, .Lrdt_fail
    ldr     x6, [sp, #32 + REGD_PROOFS_NEW]
    cmp     x6, #32
    b.ne    .Lrdt_fail
    ldr     x7, [sp, #32 + REGD_PROOFS_REPLAY]
    cmp     x7, #64
    b.ne    .Lrdt_fail

    /* 2. Exact bit-for-bit determinism across repeated runs with same seed. */
    add     x0, sp, #160
    mov     x1, #42
    mov     x2, #32
    bl      SYM(mako_sim_registrar_run)
    cbnz    x0, .Lrdt_fail
    ldr     x1, [sp, #32 + REGD_DIGEST]
    ldr     x2, [sp, #160 + REGD_DIGEST]
    cmp     x1, x2
    b.ne    .Lrdt_fail

    /* 3. Bounds rejections: rounds=0 and rounds=65 -> MAKO_ERR_INVALID. */
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #0
    bl      SYM(mako_sim_registrar_run)
    cmn     x0, #1
    b.ne    .Lrdt_fail
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #65
    bl      SYM(mako_sim_registrar_run)
    cmn     x0, #1
    b.ne    .Lrdt_fail

    /* 4. Multi-seed swarm determinism (16 seeds). */
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #288
    bl      SYM(mako_sim_registrar_swarm)
    cbnz    x0, .Lrdt_fail
    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #296
    bl      SYM(mako_sim_registrar_swarm)
    cbnz    x0, .Lrdt_fail
    ldr     x1, [sp, #288]
    ldr     x2, [sp, #296]
    cmp     x1, x2
    b.ne    .Lrdt_fail
    cbz     x1, .Lrdt_fail

    /* 5. Swarm bounds rejection: count=0 and count=257 -> MAKO_ERR_INVALID. */
    mov     x0, #1
    mov     x1, #0
    add     x2, sp, #288
    bl      SYM(mako_sim_registrar_swarm)
    cmn     x0, #1
    b.ne    .Lrdt_fail
    mov     x0, #1
    mov     x1, #257
    add     x2, sp, #288
    bl      SYM(mako_sim_registrar_swarm)
    cmn     x0, #1
    b.ne    .Lrdt_fail

    /* 6. CLI mode parsing: "registrar" ('r','e','g') -> mode 10, "reorg" ('r','e','o') -> 4. */
    mov     x0, #114
    add     x1, sp, #288
    mov     x2, #101
    mov     x3, #103
    bl      SYM(mako_sim_parse_mode)
    cmp     x0, #10
    b.ne    .Lrdt_fail
    mov     x0, #114
    add     x1, sp, #288
    mov     x2, #101
    mov     x3, #111
    bl      SYM(mako_sim_parse_mode)
    cmp     x0, #4
    b.ne    .Lrdt_fail

    mov     x0, #0
    b       .Lrdt_ret
.Lrdt_fail:
    mov     x0, #1
.Lrdt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
FN_END mako_test_sim_registrar_dst
