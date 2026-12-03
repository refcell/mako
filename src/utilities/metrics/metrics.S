/* Saturating monotonic counters, signed gauges, and bounded histograms in pure AArch64.
 * All 64-bit aligned loads/stores are single-copy atomic on ARMv8-A (event-loop & DST safe). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

/* u64 mako_metric_counter_add(u64 *c, u64 delta) -> saturating (*c + delta).
 * Proven monotonic: new_val >= old_val; saturates at UINT64_MAX on overflow. */
FN_BEGIN mako_metric_counter_add
    ldr     x2, [x0]
    adds    x3, x2, x1
    csinv   x3, x3, xzr, cc             /* if carry (overflow), saturate to ~0 = UINT64_MAX */
    str     x3, [x0]
    mov     x0, x3
    ret
FN_END mako_metric_counter_add

/* u64 mako_metric_counter_get(const u64 *c) -> *c. */
FN_BEGIN mako_metric_counter_get
    ldr     x0, [x0]
    ret
FN_END mako_metric_counter_get

/* void mako_metric_gauge_set(i64 *g, i64 val). */
FN_BEGIN mako_metric_gauge_set
    str     x1, [x0]
    ret
FN_END mako_metric_gauge_set

/* i64 mako_metric_gauge_get(const i64 *g) -> *g. */
FN_BEGIN mako_metric_gauge_get
    ldr     x0, [x0]
    ret
FN_END mako_metric_gauge_get

/* i64 mako_metric_gauge_add(i64 *g, i64 delta) -> saturating signed (*g + delta).
 * Saturates to INT64_MAX on positive overflow and INT64_MIN on negative overflow. */
FN_BEGIN mako_metric_gauge_add
    ldr     x2, [x0]
    adds    x3, x2, x1
    b.vc    .Lmga_store
    /* Signed overflow: if delta >= 0 -> INT64_MAX, else INT64_MIN. */
    mov     x4, #1
    lsl     x4, x4, #63                 /* INT64_MIN = 0x8000000000000000 */
    sub     x5, x4, #1                  /* INT64_MAX = 0x7fffffffffffffff */
    cmp     x1, #0
    csel    x3, x5, x4, ge
.Lmga_store:
    str     x3, [x0]
    mov     x0, x3
    ret
FN_END mako_metric_gauge_add

/* i64 mako_metric_hist_init(MakoHist *h, const u64 bounds[8]) -> MAKO_OK or MAKO_ERR_INVALID.
 * Validates bounds[0] <= bounds[1] <= ... <= bounds[7] and zeroes buckets/sum/count. */
FN_BEGIN mako_metric_hist_init
    mov     x2, #0                      /* i = 0 */
    mov     x3, #0                      /* prev = 0 */
.Lmhi_chk:
    cmp     x2, #HIST_NUM_BOUNDS
    b.hs    .Lmhi_zero
    ldr     x4, [x1, x2, lsl #3]
    cbz     x2, .Lmhi_set
    cmp     x4, x3
    b.lo    .Lmhi_inv                   /* bounds must be non-decreasing */
.Lmhi_set:
    str     x4, [x0, x2, lsl #3]
    mov     x3, x4
    add     x2, x2, #1
    b       .Lmhi_chk
.Lmhi_zero:
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    mov     x0, #MAKO_OK
    ret
.Lmhi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_metric_hist_init

/* void mako_metric_hist_observe(MakoHist *h, u64 sample).
 * Increments every cumulative bucket i where sample <= bounds[i], plus +Inf, sum, and count. */
FN_BEGIN mako_metric_hist_observe
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* h */
    mov     x20, x1                     /* sample */
    mov     x21, #0                     /* i = 0 */
.Lmho_loop:
    cmp     x21, #HIST_NUM_BOUNDS
    b.hs    .Lmho_inf
    ldr     x2, [x19, x21, lsl #3]      /* bounds[i] */
    cmp     x20, x2
    b.hi    .Lmho_next
    add     x0, x19, #HIST_BUCKETS
    add     x0, x0, x21, lsl #3
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
.Lmho_next:
    add     x21, x21, #1
    b       .Lmho_loop
.Lmho_inf:
    /* Always increment +Inf bucket (index 8 -> offset 64 + 64 = 128), sum, and count. */
    add     x0, x19, #128
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    add     x0, x19, #HIST_SUM
    mov     x1, x20
    bl      SYM(mako_metric_counter_add)
    add     x0, x19, #HIST_COUNT
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_metric_hist_observe
