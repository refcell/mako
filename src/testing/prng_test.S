/* Native AArch64 tests for deterministic PRNG reproducibility. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* Verify same seed produces identical stream and distinct seeds diverge. */
FN_BEGIN mako_test_prng_determinism
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sA=[sp,#32], sB=[sp,#64] */
    add     x0, sp, #32
    mov     x1, #42
    bl      SYM(mako_prng_seed)

    add     x0, sp, #64
    mov     x1, #42
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lprng_cmp_loop:
    cbz     x19, .Lprng_diff
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    cmp     x0, x20
    b.ne    .Lprng_fail
    b       .Lprng_cmp_loop

.Lprng_diff:
    add     x0, sp, #32
    mov     x1, #1
    bl      SYM(mako_prng_seed)
    add     x0, sp, #64
    mov     x1, #2
    bl      SYM(mako_prng_seed)
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    cmp     x0, x20
    b.eq    .Lprng_fail

    mov     x0, #0
    b       .Lprng_end
.Lprng_fail:
    mov     x0, #1
.Lprng_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_prng_determinism
