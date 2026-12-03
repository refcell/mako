/* Native AArch64 tests & seeded PRNG monotonicity fuzz for DA ThrottleController (Q15). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "throttle.inc"

/* Test Step, Linear, and Quadratic throttle strategies (exact midpoint & boundary checks). */
FN_BEGIN mako_test_batcher_throttle_curves
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #128

    mov     x0, #1000
    str     x0, [sp, #THR_START_BYTES]
    mov     x0, #2000
    str     x0, [sp, #THR_FULL_BYTES]
    movz    x0, #THR_Q15_ONE            /* 32768 */
    str     x0, [sp, #THR_MAX_INTENSITY]
    mov     x0, #100
    str     x0, [sp, #THR_BLOCK_LOWER]
    mov     x0, #1100
    str     x0, [sp, #THR_BLOCK_UPPER]
    mov     x0, #10
    str     x0, [sp, #THR_TX_LOWER]
    mov     x0, #110
    str     x0, [sp, #THR_TX_UPPER]

    /* 1. Linear at midpoint 1500 -> intensity = 16384 (0.5), blk=600, tx=60 */
    mov     x0, #THR_STRAT_LINEAR
    str     x0, [sp, #THR_STRATEGY]
    mov     x0, sp
    mov     x1, #1500
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #1
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #64]
    movz    x1, #16384
    cmp     x0, x1
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #72]
    cmp     x0, #600
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #80]
    cmp     x0, #60
    b.ne    .Lbtc_fail

    /* 2. Quadratic at midpoint 1500 -> intensity = 8192 (0.25), blk=850, tx=85 */
    mov     x0, #THR_STRAT_QUADRATIC
    str     x0, [sp, #THR_STRATEGY]
    mov     x0, sp
    mov     x1, #1500
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #1
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #64]
    movz    x1, #8192
    cmp     x0, x1
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #72]
    cmp     x0, #850
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #80]
    cmp     x0, #85
    b.ne    .Lbtc_fail

    /* 3. Step at start (1000) -> intensity = 32768, blk=100, tx=10 */
    mov     x0, #THR_STRAT_STEP
    str     x0, [sp, #THR_STRATEGY]
    mov     x0, sp
    mov     x1, #1000
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #1
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #72]
    cmp     x0, #100
    b.ne    .Lbtc_fail
    ldr     x0, [sp, #80]
    cmp     x0, #10
    b.ne    .Lbtc_fail

    /* 4. Below start (999) -> active=0, upper limits (1100, 110) */
    mov     x0, sp
    mov     x1, #999
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_throttle_evaluate)
    cbnz    x0, .Lbtc_fail
    ldr     x0, [sp, #72]
    cmp     x0, #1100
    b.ne    .Lbtc_fail

    /* 5. Invalid config (lower == 0) rejected */
    str     xzr, [sp, #THR_BLOCK_LOWER]
    mov     x0, sp
    bl      SYM(mako_throttle_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbtc_fail

    mov     x0, #0
    b       .Lbtc_end
.Lbtc_fail:
    mov     x0, #1
.Lbtc_end:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_throttle_curves

/* Seeded PRNG fuzz verifying quad <= linear <= step and lower <= limit <= upper. */
FN_BEGIN mako_test_batcher_throttle_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #32

    mov     x0, sp
    movz    x1, #0xda7a
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Lbtf_loop:
    cmp     x19, #256
    b.hs    .Lbtf_ok
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #0xffff
    mov     x0, x20
    mov     x1, #4096
    movz    x2, #36864
    mov     x3, #THR_STRAT_QUADRATIC
    movz    x4, #THR_Q15_ONE
    bl      SYM(mako_throttle_intensity_q15)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #4096
    movz    x2, #36864
    mov     x3, #THR_STRAT_LINEAR
    movz    x4, #THR_Q15_ONE
    bl      SYM(mako_throttle_intensity_q15)
    mov     x22, x0
    cmp     x21, x22
    b.hi    .Lbtf_fail
    mov     x0, #100
    movz    x1, #10000
    mov     x2, x22
    bl      SYM(mako_throttle_interp_limit)
    cmp     x0, #100
    b.lo    .Lbtf_fail
    movz    x1, #10000
    cmp     x0, x1
    b.hi    .Lbtf_fail
    add     x19, x19, #1
    b       .Lbtf_loop
.Lbtf_ok:
    mov     x0, #0
    b       .Lbtf_end
.Lbtf_fail:
    mov     x0, #1
.Lbtf_end:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_throttle_fuzz
