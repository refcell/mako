/* Deterministic exponential backoff + capped jitter retry policy in pure AArch64.
 * Mirrors base/base/crates/utilities/retry with zero heap allocation and overflow safety. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "retry_defs.inc"

.text

/* u64 mako_retry_sat_double(u64 val, u64 cap) -> min(sat_mul2(val), cap). */
FN_BEGIN mako_retry_sat_double
    adds    x2, x0, x0                  /* 2*val, C=1 iff overflow */
    mov     x3, #-1                     /* UINT64_MAX */
    csel    x2, x3, x2, cs
    cmp     x2, x1
    csel    x0, x1, x2, hi              /* min(sat(2*val), cap) */
    ret
FN_END mako_retry_sat_double

/* u64 mako_retry_jitter(u64 span, u64 rng) -> uniform jitter in [0, span) if span>0 else 0.
 * Uses clz power-of-two mask: ((~0ULL >> clz(span)) >> 1) & rng, zero mul/div. */
FN_BEGIN mako_retry_jitter
    cbz     x0, .Lrj_zero
    clz     x2, x0                      /* 0 <= x2 <= 63 since span != 0 */
    mov     x3, #-1
    lsr     x3, x3, x2                  /* (1 << (64 - lz)) - 1 */
    lsr     x3, x3, #1                  /* (1 << (63 - lz)) - 1 < span */
    and     x0, x1, x3
    ret
.Lrj_zero:
    mov     x0, #0
    ret
FN_END mako_retry_jitter

/* void mako_retry_init(MakoRetryPolicy *p, u64 max_attempts, u64 init_delay_ns,
 *                      u64 max_delay_ns, u64 enable_jitter)
 * Clamps max_delay >= 1 ms and init_delay in [1 ms, max_delay] per base/base RetryConfig. */
FN_BEGIN mako_retry_init
    movz    x5, #RETRY_MIN_DELAY_LO
    movk    x5, #RETRY_MIN_DELAY_HI, lsl #16    /* 1_000_000 ns (1 ms) */
    /* norm_max = max(max_delay_ns, 1 ms) */
    cmp     x3, x5
    csel    x6, x5, x3, lo
    /* norm_init = min(max(init_delay_ns, 1 ms), norm_max) */
    cmp     x2, x5
    csel    x7, x5, x2, lo
    cmp     x7, x6
    csel    x7, x6, x7, hi
    /* normalize jitter_en to 0 or 1 */
    cmp     x4, #0
    cset    x8, ne
    stp     x1, x7, [x0, #RETRY_OFF_MAX_ATTEMPTS]
    stp     x6, x7, [x0, #RETRY_OFF_MAX_DELAY_NS]
    mov     x9, #0
    stp     x9, x8, [x0, #RETRY_OFF_ATTEMPT]
    ret
FN_END mako_retry_init

/* void mako_retry_init_default(MakoRetryPolicy *p)
 * Base default bounded policy: max_attempts=5, init=100ms, max=10s, jitter=1. */
FN_BEGIN mako_retry_init_default
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #RETRY_DEF_MAX_ATTEMPTS
    movz    x2, #RETRY_DEF_INIT_LO
    movk    x2, #RETRY_DEF_INIT_HI, lsl #16
    movz    x3, #RETRY_DEF_MAX_LO
    movk    x3, #RETRY_DEF_MAX_MID, lsl #16
    movk    x3, #RETRY_DEF_MAX_HI, lsl #32
    mov     x4, #1
    bl      SYM(mako_retry_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_retry_init_default

/* void mako_retry_init_unbounded(MakoRetryPolicy *p, u64 init_delay_ns,
 *                                u64 max_delay_ns, u64 enable_jitter) */
FN_BEGIN mako_retry_init_unbounded
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, #-1                     /* UINT64_MAX = unbounded */
    bl      SYM(mako_retry_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_retry_init_unbounded

/* void mako_retry_reset(MakoRetryPolicy *p)
 * Restores cur_delay_ns = init_delay_ns and attempt = 0. */
FN_BEGIN mako_retry_reset
    ldr     x1, [x0, #RETRY_OFF_INIT_DELAY_NS]
    mov     x2, #0
    stp     x1, x2, [x0, #RETRY_OFF_CUR_DELAY_NS]
    ret
FN_END mako_retry_reset

/* u64 mako_retry_can_retry(const MakoRetryPolicy *p) -> 1 if retry allowed else 0. */
FN_BEGIN mako_retry_can_retry
    ldr     x1, [x0, #RETRY_OFF_MAX_ATTEMPTS]
    ldr     x2, [x0, #RETRY_OFF_ATTEMPT]
    cmn     x1, #1                      /* max_attempts == UINT64_MAX? */
    b.eq    .Lrcr_yes
    cmp     x2, x1
    cset    x0, lo                      /* attempt < max_attempts */
    ret
.Lrcr_yes:
    mov     x0, #1
    ret
FN_END mako_retry_can_retry

/* i64 mako_retry_next_delay_ns(MakoRetryPolicy *p, u64 rng, u64 *delay_out_ns)
 *   -> MAKO_OK (stores next delay in *delay_out_ns and advances policy)
 *      or MAKO_ERR_BOUNDS (max_attempts reached; policy unchanged). */
FN_BEGIN mako_retry_next_delay_ns
    ldr     x3, [x0, #RETRY_OFF_MAX_ATTEMPTS]
    ldr     x4, [x0, #RETRY_OFF_ATTEMPT]
    cmn     x3, #1
    b.eq    .Lrnd_go
    cmp     x4, x3
    b.hs    .Lrnd_exhausted
.Lrnd_go:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* rng */
    mov     x21, x2                     /* delay_out_ns */
    ldr     x22, [x19, #RETRY_OFF_CUR_DELAY_NS]
    ldr     x23, [x19, #RETRY_OFF_MAX_DELAY_NS]
    ldr     x24, [x19, #RETRY_OFF_JITTER_EN]
    /* base_clamped = min(cur_delay, max_delay) */
    cmp     x22, x23
    csel    x5, x23, x22, hi
    cbz     x24, .Lrnd_store_delay
    /* jitter = mako_retry_jitter(base_clamped >> 1, rng) */
    lsr     x0, x5, #1
    mov     x1, x20
    bl      SYM(mako_retry_jitter)
    /* delay = min(sat_add(base_clamped, jitter), max_delay) */
    cmp     x22, x23
    csel    x5, x23, x22, hi
    adds    x6, x5, x0
    mov     x7, #-1
    csel    x6, x7, x6, cs
    cmp     x6, x23
    csel    x5, x23, x6, hi
.Lrnd_store_delay:
    str     x5, [x21]
    /* advance cur_delay = mako_retry_sat_double(cur_delay, max_delay) */
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_retry_sat_double)
    str     x0, [x19, #RETRY_OFF_CUR_DELAY_NS]
    /* saturating increment attempt */
    ldr     x1, [x19, #RETRY_OFF_ATTEMPT]
    adds    x2, x1, #1
    mov     x3, #-1
    csel    x2, x3, x2, cs
    str     x2, [x19, #RETRY_OFF_ATTEMPT]
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrnd_exhausted:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_retry_next_delay_ns
