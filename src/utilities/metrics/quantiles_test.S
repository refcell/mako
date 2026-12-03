/* Native AArch64 tests for sliding-window exact p50/p95/p99 quantiles & Prometheus summary. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

SECTION_RODATA
L_qt_name:     .ascii "mako_block_build_us"
L_qt_exp:      .ascii "# TYPE mako_block_build_us summary\n"
               .ascii "mako_block_build_us{quantile=\"0.5\"} 50\n"
               .ascii "mako_block_build_us{quantile=\"0.95\"} 100\n"
               .ascii "mako_block_build_us{quantile=\"0.99\"} 100\n"
               .ascii "mako_block_build_us_sum 550\n"
               .ascii "mako_block_build_us_count 10\n"
L_qt_exp_end:

.text

/* i64 mako_test_metrics_quantiles(void) -> 0 on pass, -1 on failure. */
FN_BEGIN mako_test_metrics_quantiles
    sub     sp, sp, #1024
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     *   [sp, #48..591]:  MakoQuantWin (544B)
     *   [sp, #592..639]: MakoQuantSnap (48B)
     *   [sp, #640..671]: MakoJsonWriter (32B)
     *   [sp, #672..991]: prom output buffer (320B)
     *   [sp, #992..1023]: MakoPrng (32B) */

    /* 1. Empty window snapshot -> all zeros, SLO healthy */
    add     x0, sp, #48
    bl      SYM(mako_quant_init)
    add     x0, sp, #48
    add     x1, sp, #592
    bl      SYM(mako_quant_snapshot)
    cbnz    x0, .Lqt_fail
    ldr     x8, [sp, #(592 + QS_LEN)]
    cbnz    x8, .Lqt_fail
    add     x0, sp, #592
    movz    x1, #0x49F0
    movk    x1, #0x0002, lsl #16            /* 150_000 us Base seal SLO */
    bl      SYM(mako_quant_check_slo)
    cmp     x0, #1
    b.ne    .Lqt_fail

    /* 2. Observe unsorted 10..100 (reversed: 100, 90, ..., 10) -> exact p50=50, p95=100, p99=100 */
    mov     x19, #10
.Lqt_obs10:
    cbz     x19, .Lqt_obs10_done
    add     x0, sp, #48
    mov     x2, #10
    mul     x1, x19, x2
    bl      SYM(mako_quant_observe)
    sub     x19, x19, #1
    b       .Lqt_obs10
.Lqt_obs10_done:
    add     x0, sp, #48
    add     x1, sp, #592
    bl      SYM(mako_quant_snapshot)
    cbnz    x0, .Lqt_fail
    ldr     x8, [sp, #(592 + QS_MIN)]
    cmp     x8, #10
    b.ne    .Lqt_fail
    ldr     x8, [sp, #(592 + QS_P50)]
    cmp     x8, #50
    b.ne    .Lqt_fail
    ldr     x8, [sp, #(592 + QS_P95)]
    cmp     x8, #100
    b.ne    .Lqt_fail
    ldr     x8, [sp, #(592 + QS_P99)]
    cmp     x8, #100
    b.ne    .Lqt_fail
    ldr     x8, [sp, #(592 + QS_MAX)]
    cmp     x8, #100
    b.ne    .Lqt_fail
    ldr     x8, [sp, #(592 + QS_LEN)]
    cmp     x8, #10
    b.ne    .Lqt_fail

    /* 3. Verify SLO pass (limit=100) and breach (limit=99) */
    add     x0, sp, #592
    mov     x1, #100
    bl      SYM(mako_quant_check_slo)
    cmp     x0, #1
    b.ne    .Lqt_fail
    add     x0, sp, #592
    mov     x1, #99
    bl      SYM(mako_quant_check_slo)
    cbnz    x0, .Lqt_fail

    /* 4. Exact byte-for-byte Prometheus 0.0.4 summary output match */
    add     x0, sp, #640
    add     x1, sp, #672
    mov     x2, #320
    bl      SYM(mako_json_w_init)
    add     x0, sp, #640
    ADR_PAGE(x1, L_qt_name)
    ADD_PAGEOFF(x1, L_qt_name)
    mov     x2, #19
    add     x3, sp, #48
    bl      SYM(mako_prom_write_summary)
    cbnz    x0, .Lqt_fail
    ldr     x19, [sp, #(640 + JSON_W_LEN)]
    ADR_PAGE(x20, L_qt_exp)
    ADD_PAGEOFF(x20, L_qt_exp)
    ADR_PAGE(x21, L_qt_exp_end)
    ADD_PAGEOFF(x21, L_qt_exp_end)
    sub     x21, x21, x20
    cmp     x19, x21
    b.ne    .Lqt_fail
    mov     x22, #0
.Lqt_cmp_prom:
    cmp     x22, x19
    b.hs    .Lqt_wrap
    add     x8, sp, #672
    ldrb    w9, [x8, x22]
    ldrb    w10, [x20, x22]
    cmp     w9, w10
    b.ne    .Lqt_fail
    add     x22, x22, #1
    b       .Lqt_cmp_prom

    /* 5. Ring wraparound + seeded fuzz: observe 128 samples -> len==64, min<=p50<=p95<=p99<=max */
.Lqt_wrap:
    add     x0, sp, #992
    movz    x1, #0x200B
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lqt_fuzz:
    cmp     x19, #128
    b.hs    .Lqt_fuzz_check
    add     x0, sp, #992
    bl      SYM(mako_prng_next)
    and     x1, x0, #0x3FFF                 /* 0..16383 us */
    add     x0, sp, #48
    bl      SYM(mako_quant_observe)
    add     x19, x19, #1
    b       .Lqt_fuzz
.Lqt_fuzz_check:
    add     x0, sp, #48
    add     x1, sp, #592
    bl      SYM(mako_quant_snapshot)
    cbnz    x0, .Lqt_fail
    ldr     x8, [sp, #(592 + QS_LEN)]
    cmp     x8, #64
    b.ne    .Lqt_fail
    ldr     x9, [sp, #(592 + QS_MIN)]
    ldr     x10, [sp, #(592 + QS_P50)]
    ldr     x11, [sp, #(592 + QS_P95)]
    ldr     x12, [sp, #(592 + QS_P99)]
    ldr     x13, [sp, #(592 + QS_MAX)]
    cmp     x9, x10
    b.hi    .Lqt_fail
    cmp     x10, x11
    b.hi    .Lqt_fail
    cmp     x11, x12
    b.hi    .Lqt_fail
    cmp     x12, x13
    b.hi    .Lqt_fail
    /* Total count must be 10 + 128 = 138 */
    ldr     x8, [sp, #(48 + QW_COUNT)]
    cmp     x8, #138
    b.ne    .Lqt_fail

    mov     x0, #0
    b       .Lqt_ret
.Lqt_fail:
    mov     x0, #-1
.Lqt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #1024
    ret
FN_END mako_test_metrics_quantiles
