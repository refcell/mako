/* Native AArch64 unit, saturation, Prometheus exposition, and fuzz tests for metrics. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

SECTION_RODATA
.p2align 3
L_lat_bounds:
    .quad 1, 5, 10, 25, 50, 100, 150, 200
L_bad_bounds:
    .quad 1, 5, 20, 10, 50, 100, 150, 200
L_m_blocks:  .ascii "mako_l2_blocks_total"
L_m_peers:   .ascii "mako_p2p_peers"
L_m_seal:    .ascii "mako_seal_ms"
L_exp_cnt:   .ascii "# TYPE mako_l2_blocks_total counter\nmako_l2_blocks_total 42\n"
L_exp_cnt_end:
L_exp_gag:   .ascii "# TYPE mako_p2p_peers gauge\nmako_p2p_peers -5\n"
L_exp_gag_end:

/* Test 1: Saturating counter/gauge arithmetic + exact Prometheus exposition formatting. */
FN_BEGIN mako_test_metrics_counter_gauge_prom
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    /* cnt=[sp,#16], gag=[sp,#24], w=[sp,#32..55], buf=[sp,#64..319] (256) */

    /* Counter add + saturation at UINT64_MAX */
    str     xzr, [sp, #16]
    add     x0, sp, #16
    mov     x1, #42
    bl      SYM(mako_metric_counter_add)
    cmp     x0, #42
    b.ne    .Lmt_fail
    add     x0, sp, #16
    mov     x1, #-10                    /* UINT64_MAX - 9 */
    bl      SYM(mako_metric_counter_add)
    cmn     x0, #1                      /* saturated to UINT64_MAX */
    b.ne    .Lmt_fail

    /* Gauge set, signed add, and positive/negative saturation */
    add     x0, sp, #24
    mov     x1, #-5
    bl      SYM(mako_metric_gauge_set)
    add     x0, sp, #24
    bl      SYM(mako_metric_gauge_get)
    cmn     x0, #5
    b.ne    .Lmt_fail

    /* Positive overflow saturates to INT64_MAX */
    mov     x1, #1
    lsl     x1, x1, #63
    sub     x1, x1, #1                  /* INT64_MAX */
    add     x0, sp, #24
    bl      SYM(mako_metric_gauge_set)
    add     x0, sp, #24
    mov     x1, #100
    bl      SYM(mako_metric_gauge_add)
    mov     x2, #1
    lsl     x2, x2, #63
    sub     x2, x2, #1
    cmp     x0, x2
    b.ne    .Lmt_fail

    /* Format counter exposition and verify exact byte-for-byte match */
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_blocks)
    ADD_PAGEOFF(x1, L_m_blocks)
    mov     x2, #20
    mov     x3, #42
    bl      SYM(mako_prom_write_counter)
    cbnz    x0, .Lmt_fail
    ldr     x2, [sp, #32 + JSON_W_LEN]
    mov     x3, #(L_exp_cnt_end - L_exp_cnt)
    cmp     x2, x3
    b.ne    .Lmt_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_exp_cnt)
    ADD_PAGEOFF(x1, L_exp_cnt)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lmt_fail

    /* Format signed gauge exposition (-5) and verify exact match */
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    ADR_PAGE(x1, L_m_peers)
    ADD_PAGEOFF(x1, L_m_peers)
    mov     x2, #14
    mov     x3, #-5
    bl      SYM(mako_prom_write_gauge)
    cbnz    x0, .Lmt_fail
    ldr     x2, [sp, #32 + JSON_W_LEN]
    mov     x3, #(L_exp_gag_end - L_exp_gag)
    cmp     x2, x3
    b.ne    .Lmt_fail
    add     x0, sp, #64
    ADR_PAGE(x1, L_exp_gag)
    ADD_PAGEOFF(x1, L_exp_gag)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lmt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #320
    ret
.Lmt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_metrics_counter_gauge_prom

/* Test 2: Histogram monotonicity, invalid bounds rejection, Prometheus format, and fuzz. */
FN_BEGIN mako_test_metrics_hist_and_fuzz
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32..63], hist=[sp,#64..223] (160), w=[sp,#224..247], buf=[sp,#256..767] (512) */

    /* Reject unsorted bounds */
    add     x0, sp, #64
    ADR_PAGE(x1, L_bad_bounds)
    ADD_PAGEOFF(x1, L_bad_bounds)
    bl      SYM(mako_metric_hist_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmh_fail

    /* Init valid 200ms Base L2 latency buckets */
    add     x0, sp, #64
    ADR_PAGE(x1, L_lat_bounds)
    ADD_PAGEOFF(x1, L_lat_bounds)
    bl      SYM(mako_metric_hist_init)
    cbnz    x0, .Lmh_fail

    /* Seeded 512-sample fuzz verifying cumulative monotonicity b[0] <= ... <= b[8] == count */
    add     x0, sp, #32
    movz    x1, #0x9090
    movk    x1, #0x0200, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #512
    mov     x20, #0                     /* expected sum */
.Lmh_loop:
    cbz     x19, .Lmh_check
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x1, x0, #255                /* sample in 0..255 ms (some > 200ms -> +Inf only) */
    add     x20, x20, x1
    add     x0, sp, #64
    bl      SYM(mako_metric_hist_observe)
    b       .Lmh_loop
.Lmh_check:
    /* Check sum == x20, count == 512, +Inf == 512, and non-decreasing buckets */
    ldr     x1, [sp, #64 + HIST_SUM]
    cmp     x1, x20
    b.ne    .Lmh_fail
    ldr     x1, [sp, #64 + HIST_COUNT]
    cmp     x1, #512
    b.ne    .Lmh_fail
    ldr     x1, [sp, #64 + 128]         /* +Inf bucket */
    cmp     x1, #512
    b.ne    .Lmh_fail
    mov     x2, #0
    mov     x3, #0                      /* prev bucket count */
.Lmh_mono:
    cmp     x2, #HIST_NUM_BUCKETS
    b.hs    .Lmh_prom
    add     x4, sp, #64 + HIST_BUCKETS
    ldr     x5, [x4, x2, lsl #3]
    cmp     x5, x3
    b.lo    .Lmh_fail
    mov     x3, x5
    add     x2, x2, #1
    b       .Lmh_mono
.Lmh_prom:
    /* Format full histogram block into 512-byte buffer */
    add     x0, sp, #224
    add     x1, sp, #256
    mov     x2, #512
    bl      SYM(mako_json_w_init)
    add     x0, sp, #224
    ADR_PAGE(x1, L_m_seal)
    ADD_PAGEOFF(x1, L_m_seal)
    mov     x2, #12
    add     x3, sp, #64
    bl      SYM(mako_prom_write_hist)
    cbnz    x0, .Lmh_fail
    ldr     x1, [sp, #224 + JSON_W_LEN]
    cmp     x1, #200
    b.lo    .Lmh_fail

    mov     x0, #0
    b       .Lmh_done
.Lmh_fail:
    mov     x0, #1
.Lmh_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_test_metrics_hist_and_fuzz
