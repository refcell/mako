/* Bounded sliding-window exact p50/p95/p99 latency quantile estimator & Prometheus summary. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

SECTION_RODATA
L_qs_type:       .ascii "# TYPE "
L_qs_sum_hdr:    .ascii " summary\n"
L_qs_q_a:        .ascii "{quantile=\""
L_qs_q_b:        .ascii "\"} "
L_qs_sum_s:      .ascii "_sum "
L_qs_cnt_s:      .ascii "_count "
L_qs_p50:        .ascii "0.5"
L_qs_p95:        .ascii "0.95"
L_qs_p99:        .ascii "0.99"

.text

/* 1. u64 mako_quant_div100(u64 x) -> floor(x / 100). Isolated pure leaf udiv for Z3 speed. */
FN_BEGIN mako_quant_div100
    mov     x1, #100
    udiv    x0, x0, x1
    ret
FN_END mako_quant_div100

/* 2. void mako_quant_init(MakoQuantWin *q).
 * Zeroes header counters and all 64 sliding-window sample slots. Pure leaf. */
FN_BEGIN mako_quant_init
    stp     xzr, xzr, [x0, #QW_COUNT]
    stp     xzr, xzr, [x0, #QW_HEAD]
    mov     x1, #0
.Lqi_loop:
    cmp     x1, #QUANT_WINDOW_CAP
    b.hs    .Lqi_done
    add     x2, x0, #QW_SAMPLES
    str     xzr, [x2, x1, lsl #3]
    add     x1, x1, #1
    b       .Lqi_loop
.Lqi_done:
    ret
FN_END mako_quant_init

/* 3. void mako_quant_observe(MakoQuantWin *q, u64 val).
 * Appends val to 64-slot ring buffer with saturating total count & sum. Pure leaf. */
FN_BEGIN mako_quant_observe
    ldr     x2, [x0, #QW_HEAD]
    and     x2, x2, #QUANT_WINDOW_MASK
    add     x3, x0, #QW_SAMPLES
    str     x1, [x3, x2, lsl #3]
    add     x2, x2, #1
    and     x2, x2, #QUANT_WINDOW_MASK
    str     x2, [x0, #QW_HEAD]
    /* len = min(len + 1, QUANT_WINDOW_CAP) */
    ldr     x4, [x0, #QW_LEN]
    cmp     x4, #QUANT_WINDOW_CAP
    b.hs    .Lqo_len_cap
    add     x4, x4, #1
    b       .Lqo_len_st
.Lqo_len_cap:
    mov     x4, #QUANT_WINDOW_CAP
.Lqo_len_st:
    str     x4, [x0, #QW_LEN]
    /* count = sat_add(count, 1) */
    ldr     x5, [x0, #QW_COUNT]
    adds    x6, x5, #1
    csinv   x6, x6, xzr, cc
    str     x6, [x0, #QW_COUNT]
    /* sum = sat_add(sum, val) */
    ldr     x7, [x0, #QW_SUM]
    adds    x8, x7, x1
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #QW_SUM]
    ret
FN_END mako_quant_observe

/* 4. void mako_quant_insert_sorted(u64 *arr, u64 len, u64 val).
 * Pre: len < 64. Inserts val in ascending order into arr[0..len]. Pure leaf. */
FN_BEGIN mako_quant_insert_sorted
    mov     x3, x1                          /* j = len */
.Lqis_loop:
    cbz     x3, .Lqis_put
    sub     x4, x3, #1
    ldr     x5, [x0, x4, lsl #3]
    cmp     x5, x2
    b.ls    .Lqis_put
    str     x5, [x0, x3, lsl #3]
    mov     x3, x4
    b       .Lqis_loop
.Lqis_put:
    str     x2, [x0, x3, lsl #3]
    ret
FN_END mako_quant_insert_sorted

/* 5. void mako_quant_sort_copy(const u64 *src, u64 n, u64 *dst).
 * Copies and sorts n <= 64 samples from src into dst in ascending order. */
FN_BEGIN mako_quant_sort_copy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* src */
    mov     x20, x1                         /* n */
    cmp     x20, #QUANT_WINDOW_CAP
    b.ls    .Lqsc_ok
    mov     x20, #QUANT_WINDOW_CAP
.Lqsc_ok:
    mov     x21, x2                         /* dst */
    mov     x22, #0                         /* i */
.Lqsc_loop:
    cmp     x22, x20
    b.hs    .Lqsc_done
    ldr     x2, [x19, x22, lsl #3]
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_quant_insert_sorted)
    add     x22, x22, #1
    b       .Lqsc_loop
.Lqsc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_quant_sort_copy

/* 6. u64 mako_quant_rank_idx(u64 n, u64 pct).
 * Pre: 1 <= n <= 64, 1 <= pct <= 100.
 * Returns nearest-rank 0-based index ceil(n * pct / 100) - 1 clamped to [0, n - 1]. */
FN_BEGIN mako_quant_rank_idx
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* n */
    mul     x0, x0, x1                      /* n * pct <= 6400 */
    add     x0, x0, #99                     /* n * pct + 99 */
    bl      SYM(mako_quant_div100)          /* rank = ceil(n * pct / 100) */
    cbz     x0, .Lqri_ret
    sub     x0, x0, #1
    sub     x1, x19, #1
    cmp     x0, x1
    csel    x0, x0, x1, ls
.Lqri_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_quant_rank_idx

/* 7. i64 mako_quant_snapshot(const MakoQuantWin *q, MakoQuantSnap *out) -> MAKO_OK or ERR_INVALID.
 * Computes exact min, p50, p95, p99, max over the active sliding window without heap allocation. */
FN_BEGIN mako_quant_snapshot
    ldr     x2, [x0, #QW_LEN]
    cmp     x2, #QUANT_WINDOW_CAP
    b.hi    .Lqsn_inv
    cbnz    x2, .Lqsn_nonempty
    stp     xzr, xzr, [x1, #QS_MIN]
    stp     xzr, xzr, [x1, #QS_P95]
    stp     xzr, xzr, [x1, #QS_MAX]
    mov     x0, #MAKO_OK
    ret
.Lqsn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lqsn_nonempty:
    sub     sp, sp, #608
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                         /* out */
    mov     x20, x2                         /* n in [1, 64] */
    /* sorted[0..63] at [sp, #80..591] */
    add     x0, x0, #QW_SAMPLES
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_quant_sort_copy)
    add     x21, sp, #80                    /* sorted base */
    ldr     x22, [x21]                      /* min = sorted[0] */
    mov     x0, x20
    mov     x1, #50
    bl      SYM(mako_quant_rank_idx)
    ldr     x23, [x21, x0, lsl #3]          /* p50 */
    mov     x0, x20
    mov     x1, #95
    bl      SYM(mako_quant_rank_idx)
    ldr     x24, [x21, x0, lsl #3]          /* p95 */
    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_quant_rank_idx)
    ldr     x25, [x21, x0, lsl #3]          /* p99 */
    sub     x9, x20, #1
    ldr     x26, [x21, x9, lsl #3]          /* max = sorted[n - 1] */
    /* Defer out-pointer writes until after epilogue callee-saved restores. */
    mov     x1, x19
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x26
    mov     x7, x20
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #608
    stp     x2, x3, [x1, #QS_MIN]
    stp     x4, x5, [x1, #QS_P95]
    stp     x6, x7, [x1, #QS_MAX]
    mov     x0, #MAKO_OK
    ret
FN_END mako_quant_snapshot

/* 8. u64 mako_quant_check_slo(const MakoQuantSnap *snap, u64 p99_limit_us) -> 1 (ok) or 0 (breach).
 * Returns 1 when window is empty or snap->p99 <= p99_limit_us (e.g. 150_000 us Base seal SLO). */
FN_BEGIN mako_quant_check_slo
    ldr     x2, [x0, #QS_LEN]
    cbz     x2, .Lqslo_ok
    ldr     x3, [x0, #QS_P99]
    cmp     x3, x1
    cset    x0, ls
    ret
.Lqslo_ok:
    mov     x0, #1
    ret
FN_END mako_quant_check_slo

/* 9. i64 mako_prom_write_summary_head(MakoJsonWriter *w, const u8 *name, u64 nlen)
 * -> MAKO_OK or MAKO_ERR_BOUNDS. Emits "# TYPE <name> summary\n". */
FN_BEGIN mako_prom_write_summary_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x1, L_qs_type)
    ADD_PAGEOFF(x1, L_qs_type)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwsh_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwsh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_qs_sum_hdr)
    ADD_PAGEOFF(x1, L_qs_sum_hdr)
    mov     x2, #9
    bl      SYM(mako_json_w_raw)
.Lpwsh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_prom_write_summary_head

/* 10. i64 mako_prom_write_quantile(MakoJsonWriter *w, const u8 *name, u64 nlen,
 *                                  const u8 *qstr, u64 qlen, u64 val)
 * -> MAKO_OK or MAKO_ERR_BOUNDS. Emits "<name>{quantile=\"<qstr>\"} <val>\n". */
FN_BEGIN mako_prom_write_quantile
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x3                         /* qstr */
    mov     x21, x4                         /* qlen */
    mov     x22, x5                         /* val */
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwq_ret
    mov     x0, x19
    ADR_PAGE(x1, L_qs_q_a)
    ADD_PAGEOFF(x1, L_qs_q_a)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwq_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwq_ret
    mov     x0, x19
    ADR_PAGE(x1, L_qs_q_b)
    ADD_PAGEOFF(x1, L_qs_q_b)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwq_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwq_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lpwq_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_quantile

/* 11. i64 mako_prom_write_summary_tail(MakoJsonWriter *w, const u8 *name, u64 nlen,
 *                                      u64 sum, u64 count) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_prom_write_summary_tail
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* name */
    mov     x21, x2                         /* nlen */
    mov     x22, x3                         /* sum */
    mov     x23, x4                         /* count */
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    ADR_PAGE(x1, L_qs_sum_s)
    ADD_PAGEOFF(x1, L_qs_sum_s)
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    ADR_PAGE(x1, L_qs_cnt_s)
    ADD_PAGEOFF(x1, L_qs_cnt_s)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwst_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lpwst_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_summary_tail

/* 12. i64 mako_prom_write_summary(MakoJsonWriter *w, const u8 *name, u64 nlen,
 *                                 const MakoQuantWin *q)
 * -> MAKO_OK, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID.
 * Emits Prometheus 0.0.4 summary with 0.5, 0.95, 0.99 quantiles plus _sum and _count. */
FN_BEGIN mako_prom_write_summary
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoQuantSnap at [sp, #48..95] */
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* name */
    mov     x21, x2                         /* nlen */
    mov     x22, x3                         /* q */
    mov     x0, x22
    add     x1, sp, #48
    bl      SYM(mako_quant_snapshot)
    cbnz    x0, .Lpws_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_prom_write_summary_head)
    cbnz    x0, .Lpws_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_qs_p50)
    ADD_PAGEOFF(x3, L_qs_p50)
    mov     x4, #3
    ldr     x5, [sp, #(48 + QS_P50)]
    bl      SYM(mako_prom_write_quantile)
    cbnz    x0, .Lpws_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_qs_p95)
    ADD_PAGEOFF(x3, L_qs_p95)
    mov     x4, #4
    ldr     x5, [sp, #(48 + QS_P95)]
    bl      SYM(mako_prom_write_quantile)
    cbnz    x0, .Lpws_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_qs_p99)
    ADD_PAGEOFF(x3, L_qs_p99)
    mov     x4, #4
    ldr     x5, [sp, #(48 + QS_P99)]
    bl      SYM(mako_prom_write_quantile)
    cbnz    x0, .Lpws_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x22, #QW_SUM]
    ldr     x4, [x22, #QW_COUNT]
    bl      SYM(mako_prom_write_summary_tail)
.Lpws_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_prom_write_summary
