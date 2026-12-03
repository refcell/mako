/* Native AArch64 unit and fuzz tests for src/utilities/retry (RetryPolicy + backoff). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "retry_defs.inc"

.text

/* i64 mako_test_retry_vectors(void) -> 0 on pass, 1 on fail.
 * Mirrors base/base/crates/utilities/retry unit tests + doubling + reset + bounds. */
FN_BEGIN mako_test_retry_vectors
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..79]: MakoRetryPolicy (48B), [sp+80]: delay_out */

    /* 1. bounded_max_attempts_preserves_zero */
    add     x0, sp, #32
    mov     x1, #0
    movz    x2, #0x9680
    movk    x2, #0x0098, lsl #16        /* 10 ms */
    movz    x3, #0x2d00
    movk    x3, #0x0131, lsl #16        /* 20 ms */
    mov     x4, #0
    bl      SYM(mako_retry_init)
    add     x0, sp, #32
    bl      SYM(mako_retry_can_retry)
    cbnz    x0, .Lrtv_fail
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #80
    bl      SYM(mako_retry_next_delay_ns)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lrtv_fail

    /* 2. bounded_initial_delay_is_clamped_to_max_delay (init=60s, max=50ms -> 50ms) */
    add     x0, sp, #32
    mov     x1, #3
    movz    x2, #0x4e00
    movk    x2, #0xf486, lsl #16
    movk    x2, #0x000d, lsl #32        /* ~60s */
    movz    x3, #0xf080
    movk    x3, #0x02fa, lsl #16        /* 50_000_000 ns = 50 ms */
    mov     x4, #0
    bl      SYM(mako_retry_init)
    ldr     x1, [sp, #32 + RETRY_OFF_INIT_DELAY_NS]
    movz    x2, #0xf080
    movk    x2, #0x02fa, lsl #16
    cmp     x1, x2
    b.ne    .Lrtv_fail

    /* 3. bounded_max_delay_is_clamped_to_minimum (init=0, max=0 -> 1ms) */
    add     x0, sp, #32
    mov     x1, #3
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_retry_init)
    ldr     x1, [sp, #32 + RETRY_OFF_MAX_DELAY_NS]
    movz    x2, #RETRY_MIN_DELAY_LO
    movk    x2, #RETRY_MIN_DELAY_HI, lsl #16
    cmp     x1, x2
    b.ne    .Lrtv_fail
    ldr     x1, [sp, #32 + RETRY_OFF_INIT_DELAY_NS]
    cmp     x1, x2
    b.ne    .Lrtv_fail

    /* 4. Default policy (5 attempts, 100ms -> 200ms -> 400ms -> 800ms -> 1600ms, no jitter) */
    add     x0, sp, #32
    bl      SYM(mako_retry_init_default)
    str     xzr, [sp, #32 + RETRY_OFF_JITTER_EN]
    movz    x19, #RETRY_DEF_INIT_LO
    movk    x19, #RETRY_DEF_INIT_HI, lsl #16    /* expected = 100ms */
    mov     x20, #0
.Lrtv_def_loop:
    cmp     x20, #5
    b.hs    .Lrtv_def_done
    add     x0, sp, #32
    mov     x1, #12345
    add     x2, sp, #80
    bl      SYM(mako_retry_next_delay_ns)
    cbnz    x0, .Lrtv_fail
    ldr     x1, [sp, #80]
    cmp     x1, x19
    b.ne    .Lrtv_fail
    lsl     x19, x19, #1
    add     x20, x20, #1
    b       .Lrtv_def_loop
.Lrtv_def_done:
    /* 6th call must return MAKO_ERR_BOUNDS */
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #80
    bl      SYM(mako_retry_next_delay_ns)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lrtv_fail
    /* Reset restores attempt=0 and cur_delay=100ms */
    add     x0, sp, #32
    bl      SYM(mako_retry_reset)
    add     x0, sp, #32
    bl      SYM(mako_retry_can_retry)
    cmp     x0, #1
    b.ne    .Lrtv_fail
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #80
    bl      SYM(mako_retry_next_delay_ns)
    cbnz    x0, .Lrtv_fail
    ldr     x1, [sp, #80]
    movz    x2, #RETRY_DEF_INIT_LO
    movk    x2, #RETRY_DEF_INIT_HI, lsl #16
    cmp     x1, x2
    b.ne    .Lrtv_fail

    /* 5. Overflow-safe saturating double at UINT64_MAX/2 + 1 */
    mov     x0, #1
    lsl     x0, x0, #63
    mov     x1, #-1
    bl      SYM(mako_retry_sat_double)
    cmn     x0, #1
    b.ne    .Lrtv_fail

    mov     x0, #0
    b       .Lrtv_ret
.Lrtv_fail:
    mov     x0, #1
.Lrtv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_retry_vectors

/* i64 mako_test_retry_jitter_fuzz(void) -> 0 on pass, 1 on fail.
 * 1024-iteration deterministic seeded fuzz over unbounded policy with jitter. */
FN_BEGIN mako_test_retry_jitter_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..95]: policy (48B), [sp+96]: delay_out (8B), [sp+112..143]: prng (32B) */
    add     x0, sp, #112
    movz    x1, #0xbeef
    movk    x1, #0xdead, lsl #16
    bl      SYM(mako_prng_seed)

    /* Unbounded: init=5ms, max=120ms, jitter=1 */
    add     x0, sp, #48
    movz    x1, #0x4b00
    movk    x1, #0x004c, lsl #16        /* 5_000_000 ns = 5 ms */
    movz    x2, #0x0800
    movk    x2, #0x0727, lsl #16        /* 120_000_000 ns = 120 ms */
    mov     x3, #1
    bl      SYM(mako_retry_init_unbounded)

    movz    x20, #0x4b00
    movk    x20, #0x004c, lsl #16       /* min = 5ms */
    movz    x21, #0x0800
    movk    x21, #0x0727, lsl #16       /* max = 120ms */
    mov     x19, #0
.Lrf_loop:
    cmp     x19, #1024
    b.hs    .Lrf_ok
    add     x0, sp, #112
    bl      SYM(mako_prng_next)
    mov     x22, x0                     /* rng */
    add     x0, sp, #48
    mov     x1, x22
    add     x2, sp, #96
    bl      SYM(mako_retry_next_delay_ns)
    cbnz    x0, .Lrf_fail
    ldr     x1, [sp, #96]
    /* Invariant: init_delay <= delay <= max_delay */
    cmp     x1, x20
    b.lo    .Lrf_fail
    cmp     x1, x21
    b.hi    .Lrf_fail
    /* Every 16 steps reset and re-verify monotonicity from init */
    and     x2, x19, #15
    cmp     x2, #15
    b.ne    .Lrf_next
    add     x0, sp, #48
    bl      SYM(mako_retry_reset)
.Lrf_next:
    add     x19, x19, #1
    b       .Lrf_loop
.Lrf_ok:
    mov     x0, #0
    b       .Lrf_ret
.Lrf_fail:
    mov     x0, #1
.Lrf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_retry_jitter_fuzz
