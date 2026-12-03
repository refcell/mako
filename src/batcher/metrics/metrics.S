/* BatcherMetrics telemetry registry & Prometheus 0.0.4 exposition in pure AArch64.
 *
 * Matches base/base crates/batcher/{encoder/src/metrics.rs,cli/src/metrics.rs}.
 * Zero heap allocation; saturating monotonic u64 counters, signed i64 gauges,
 * and 8-bucket cumulative histograms composed over src/utilities/metrics/.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics.inc"

SECTION_RODATA
.balign 8
/* Canonical histogram upper bounds matching base/base cli/src/metrics.rs. */
L_bmet_b_comp:   .quad 1000, 2500, 4000, 5000, 6000, 7500, 8500, 9500
L_bmet_b_dur:    .quad 1, 2, 5, 10, 20, 30, 40, 50
L_bmet_b_l2:     .quad 1, 2, 5, 10, 50, 100, 500, 2000
L_bmet_b_blobs:  .quad 1, 2, 3, 4, 5, 6, 8, 12
L_bmet_b_fill:   .quad 200, 1000, 2500, 5000, 7500, 8500, 9500, 10000

L_bm_type_pfx:   .ascii "# TYPE "
.equ L_bm_type_pfx_len, . - L_bm_type_pfx
L_bm_type_cnt:   .ascii " counter\n"
.equ L_bm_type_cnt_len, . - L_bm_type_cnt

/* Unlabeled counter names. */
L_bm_ch_open:    .ascii "batcher_channel_opened_total"
.equ L_bm_ch_open_len, . - L_bm_ch_open
L_bm_ch_fsub:    .ascii "batcher_channel_fully_submitted_total"
.equ L_bm_ch_fsub_len, . - L_bm_ch_fsub
L_bm_ch_repl:    .ascii "batcher_channel_replay_total"
.equ L_bm_ch_repl_len, . - L_bm_ch_repl
L_bm_blob_ub:    .ascii "batcher_blob_used_bytes_total"
.equ L_bm_blob_ub_len, . - L_bm_blob_ub
L_bm_in_b:       .ascii "batcher_input_bytes_total"
.equ L_bm_in_b_len, . - L_bm_in_b
L_bm_out_b:      .ascii "batcher_output_bytes_total"
.equ L_bm_out_b_len, . - L_bm_out_b

/* Labeled counter family names & line prefixes. */
L_bm_ch_cls:     .ascii "batcher_channel_closed_total"
.equ L_bm_ch_cls_len, . - L_bm_ch_cls
L_bm_cls_0:      .ascii "batcher_channel_closed_total{reason=\"soft_target\"} "
.equ L_bm_cls_0_len, . - L_bm_cls_0
L_bm_cls_1:      .ascii "batcher_channel_closed_total{reason=\"protocol_limit\"} "
.equ L_bm_cls_1_len, . - L_bm_cls_1
L_bm_cls_2:      .ascii "batcher_channel_closed_total{reason=\"timeout\"} "
.equ L_bm_cls_2_len, . - L_bm_cls_2
L_bm_cls_3:      .ascii "batcher_channel_closed_total{reason=\"flush\"} "
.equ L_bm_cls_3_len, . - L_bm_cls_3
L_bm_cls_4:      .ascii "batcher_channel_closed_total{reason=\"discard\"} "
.equ L_bm_cls_4_len, . - L_bm_cls_4

L_bm_rst:        .ascii "batcher_pipeline_reset_total"
.equ L_bm_rst_len, . - L_bm_rst
L_bm_rst_0:      .ascii "batcher_pipeline_reset_total{reason=\"source_reorg\"} "
.equ L_bm_rst_0_len, . - L_bm_rst_0
L_bm_rst_1:      .ascii "batcher_pipeline_reset_total{reason=\"ingest_reorg\"} "
.equ L_bm_rst_1_len, . - L_bm_rst_1
L_bm_rst_2:      .ascii "batcher_pipeline_reset_total{reason=\"safe_head_reorg\"} "
.equ L_bm_rst_2_len, . - L_bm_rst_2
L_bm_rst_3:      .ascii "batcher_pipeline_reset_total{reason=\"safe_head_mismatch\"} "
.equ L_bm_rst_3_len, . - L_bm_rst_3
L_bm_rst_4:      .ascii "batcher_pipeline_reset_total{reason=\"stalled_channel\"} "
.equ L_bm_rst_4_len, . - L_bm_rst_4
L_bm_rst_5:      .ascii "batcher_pipeline_reset_total{reason=\"admin_stop\"} "
.equ L_bm_rst_5_len, . - L_bm_rst_5

L_bm_sub:        .ascii "batcher_submission_total"
.equ L_bm_sub_len, . - L_bm_sub
L_bm_sub_0:      .ascii "batcher_submission_total{outcome=\"submitted\"} "
.equ L_bm_sub_0_len, . - L_bm_sub_0
L_bm_sub_1:      .ascii "batcher_submission_total{outcome=\"confirmed\"} "
.equ L_bm_sub_1_len, . - L_bm_sub_1
L_bm_sub_2:      .ascii "batcher_submission_total{outcome=\"failed\"} "
.equ L_bm_sub_2_len, . - L_bm_sub_2

L_bm_da:         .ascii "batcher_da_bytes_submitted_total"
.equ L_bm_da_len, . - L_bm_da
L_bm_da_0:       .ascii "batcher_da_bytes_submitted_total{da_type=\"blob\"} "
.equ L_bm_da_0_len, . - L_bm_da_0
L_bm_da_1:       .ascii "batcher_da_bytes_submitted_total{da_type=\"calldata\"} "
.equ L_bm_da_1_len, . - L_bm_da_1

/* Gauge names. */
L_bm_g_bal:      .ascii "batcher_balance"
.equ L_bm_g_bal_len, . - L_bm_g_bal
L_bm_g_pfr:      .ascii "batcher_pending_frames"
.equ L_bm_g_pfr_len, . - L_bm_g_pfr
L_bm_g_pbl:      .ascii "batcher_pending_blocks"
.equ L_bm_g_pbl_len, . - L_bm_g_pbl
L_bm_g_inf:      .ascii "batcher_in_flight_submissions"
.equ L_bm_g_inf_len, . - L_bm_g_inf
L_bm_g_ws:       .ascii "batcher_l1_head_subscription_active"
.equ L_bm_g_ws_len, . - L_bm_g_ws

/* Histogram names. */
L_bm_h_comp:     .ascii "batcher_channel_compression_ratio_bps"
.equ L_bm_h_comp_len, . - L_bm_h_comp
L_bm_h_dur:      .ascii "batcher_channel_duration_blocks"
.equ L_bm_h_dur_len, . - L_bm_h_dur
L_bm_h_l2:       .ascii "batcher_l2_blocks_per_channel"
.equ L_bm_h_l2_len, . - L_bm_h_l2
L_bm_h_blobs:    .ascii "batcher_blobs_per_tx"
.equ L_bm_h_blobs_len, . - L_bm_h_blobs
L_bm_h_fill:     .ascii "batcher_blob_fill_ratio_bps"
.equ L_bm_h_fill_len, . - L_bm_h_fill

/* Leaf: u64 mako_bmet_load_u64(const BatcherMetrics *m, u64 off) -> *(u64 *)(m + off). */
FN_BEGIN mako_bmet_load_u64
    ldr     x0, [x0, x1]
    ret
FN_END mako_bmet_load_u64

/* Leaf: void mako_bmet_zero_state(BatcherMetrics *m). Zeroes all 1024 bytes. */
FN_BEGIN mako_bmet_zero_state
    mov     x1, #0
.Lbmz_loop:
    cmp     x1, #BMET_SIZE
    b.hs    .Lbmz_done
    add     x2, x0, x1
    stp     xzr, xzr, [x2]
    add     x1, x1, #16
    b       .Lbmz_loop
.Lbmz_done:
    ret
FN_END mako_bmet_zero_state

/* i64 mako_bmet_init(BatcherMetrics *m) -> MAKO_OK.
 * Zeroes counters/gauges/flags and initializes all 5 canonical histograms. */
FN_BEGIN mako_bmet_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bmet_zero_state)
    add     x0, x19, #BMET_H_COMP_RATIO
    ADR_PAGE(x1, L_bmet_b_comp)
    ADD_PAGEOFF(x1, L_bmet_b_comp)
    bl      SYM(mako_metric_hist_init)
    add     x0, x19, #BMET_H_CH_DUR
    ADR_PAGE(x1, L_bmet_b_dur)
    ADD_PAGEOFF(x1, L_bmet_b_dur)
    bl      SYM(mako_metric_hist_init)
    add     x0, x19, #BMET_H_L2_PER_CH
    ADR_PAGE(x1, L_bmet_b_l2)
    ADD_PAGEOFF(x1, L_bmet_b_l2)
    bl      SYM(mako_metric_hist_init)
    add     x0, x19, #BMET_H_BLOBS_TX
    ADR_PAGE(x1, L_bmet_b_blobs)
    ADD_PAGEOFF(x1, L_bmet_b_blobs)
    bl      SYM(mako_metric_hist_init)
    add     x0, x19, #BMET_H_BLOB_FILL
    ADR_PAGE(x1, L_bmet_b_fill)
    ADD_PAGEOFF(x1, L_bmet_b_fill)
    bl      SYM(mako_metric_hist_init)
    mov     x0, #MAKO_OK
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_init

/* u64 mako_bmet_record_channel_opened(BatcherMetrics *m) -> new channel_opened_total. */
FN_BEGIN mako_bmet_record_channel_opened
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bmet_record_channel_opened

/* i64 mako_bmet_record_channel_closed(BatcherMetrics *m, u64 reason, u64 comp_bps,
 *                                     u64 dur_blocks, u64 l2_blocks) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bmet_record_channel_closed
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cmp     x1, #BMET_REASON_COUNT
    b.hs    .Lbmcc_inv
    mov     x19, x0
    mov     x20, x2                     /* comp_bps */
    mov     x21, x3                     /* dur_blocks */
    mov     x22, x4                     /* l2_blocks */
    add     x0, x19, #BMET_CH_CLOSED
    add     x0, x0, x1, lsl #3
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    add     x0, x19, #BMET_H_COMP_RATIO
    mov     x1, x20
    bl      SYM(mako_metric_hist_observe)
    add     x0, x19, #BMET_H_CH_DUR
    mov     x1, x21
    bl      SYM(mako_metric_hist_observe)
    add     x0, x19, #BMET_H_L2_PER_CH
    mov     x1, x22
    bl      SYM(mako_metric_hist_observe)
    mov     x0, #MAKO_OK
    b       .Lbmcc_ret
.Lbmcc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbmcc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bmet_record_channel_closed

/* i64 mako_bmet_record_reset(BatcherMetrics *m, u64 reason) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bmet_record_reset
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #BMET_RESET_COUNT
    b.hs    .Lbmr_inv
    add     x0, x0, #BMET_PIPE_RESET
    add     x0, x0, x1, lsl #3
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    mov     x0, #MAKO_OK
    b       .Lbmr_ret
.Lbmr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbmr_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bmet_record_reset

/* i64 mako_bmet_record_submission(BatcherMetrics *m, u64 outcome, u64 da_type,
 *                                 u64 da_bytes, u64 blobs, u64 fill_bps) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bmet_record_submission
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x1, #BMET_OUTCOME_COUNT
    b.hs    .Lbms_inv
    cmp     x2, #BMET_DA_COUNT
    b.hs    .Lbms_inv
    mov     x19, x0                     /* m */
    mov     x20, x1                     /* outcome */
    mov     x21, x2                     /* da_type */
    mov     x22, x3                     /* da_bytes */
    mov     x23, x4                     /* blobs */
    mov     x24, x5                     /* fill_bps */
    add     x0, x19, #BMET_SUBMISSION
    add     x0, x0, x20, lsl #3
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
    cbnz    x20, .Lbms_ok               /* DA byte/blob telemetry only on SUBMITTED */
    add     x0, x19, #BMET_DA_BYTES
    add     x0, x0, x21, lsl #3
    mov     x1, x22
    bl      SYM(mako_metric_counter_add)
    cbnz    x21, .Lbms_ok               /* Blob histograms only on DA_BLOB */
    add     x0, x19, #BMET_BLOB_USED_B
    mov     x1, x22
    bl      SYM(mako_metric_counter_add)
    add     x0, x19, #BMET_H_BLOBS_TX
    mov     x1, x23
    bl      SYM(mako_metric_hist_observe)
    add     x0, x19, #BMET_H_BLOB_FILL
    mov     x1, x24
    bl      SYM(mako_metric_hist_observe)
.Lbms_ok:
    mov     x0, #MAKO_OK
    b       .Lbms_ret
.Lbms_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbms_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bmet_record_submission

/* void mako_bmet_record_channel_io(BatcherMetrics *m, u64 in_bytes, u64 out_bytes,
 *                                  u64 fully_sub, u64 replayed). */
FN_BEGIN mako_bmet_record_channel_io
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* m */
    mov     x20, x2                     /* out_bytes */
    mov     x21, x3                     /* fully_sub */
    mov     x22, x4                     /* replayed */
    add     x0, x19, #BMET_INPUT_B
    bl      SYM(mako_metric_counter_add)
    add     x0, x19, #BMET_OUTPUT_B
    mov     x1, x20
    bl      SYM(mako_metric_counter_add)
    cbz     x21, .Lbmio_rep
    add     x0, x19, #BMET_CH_FULL_SUB
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
.Lbmio_rep:
    cbz     x22, .Lbmio_done
    add     x0, x19, #BMET_CH_REPLAY
    mov     x1, #1
    bl      SYM(mako_metric_counter_add)
.Lbmio_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bmet_record_channel_io

/* Leaf: void mako_bmet_set_gauges(BatcherMetrics *m, i64 pend_frames, i64 pend_blocks,
 *                                 i64 in_flight, u64 l1_ws_active). */
FN_BEGIN mako_bmet_set_gauges
    cmp     x4, #0
    cset    x5, ne
    stp     x1, x2, [x0, #BMET_PENDING_FRAMES]
    stp     x3, x5, [x0, #BMET_IN_FLIGHT]
    ret
FN_END mako_bmet_set_gauges

/* Leaf: void mako_bmet_set_balance(BatcherMetrics *m, i64 balance_gwei). */
FN_BEGIN mako_bmet_set_balance
    str     x1, [x0, #BMET_BALANCE_GWEI]
    ldr     x2, [x0, #BMET_FLAGS]
    orr     x2, x2, #BMET_FLAG_BALANCE_SET
    str     x2, [x0, #BMET_FLAGS]
    ret
FN_END mako_bmet_set_balance

/* i64 mako_bmet_write_type_counter(MakoJsonWriter *w, const u8 *name, u64 nlen).
 * Emits "# TYPE <name> counter\n". */
FN_BEGIN mako_bmet_write_type_counter
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x1, L_bm_type_pfx)
    ADD_PAGEOFF(x1, L_bm_type_pfx)
    mov     x2, #L_bm_type_pfx_len
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbmwt_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbmwt_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_type_cnt)
    ADD_PAGEOFF(x1, L_bm_type_cnt)
    mov     x2, #L_bm_type_cnt_len
    bl      SYM(mako_json_w_raw)
.Lbmwt_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bmet_write_type_counter

/* i64 mako_bmet_emit_sample_field(MakoJsonWriter *w, const BatcherMetrics *m, u64 off,
 *                                 const u8 *prefix, u64 plen).
 * Emits "<prefix><m[off]>\n". */
FN_BEGIN mako_bmet_emit_sample_field
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* m */
    mov     x21, x2                     /* off */
    mov     x1, x3                      /* prefix */
    mov     x2, x4                      /* plen */
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbmes_ret
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bmet_load_u64)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbmes_ret
    mov     x0, x19
    mov     x1, #10                     /* '\n' */
    bl      SYM(mako_json_w_byte)
.Lbmes_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bmet_emit_sample_field

/* i64 mako_bmet_emit_counter_field(MakoJsonWriter *w, const BatcherMetrics *m, u64 off,
 *                                  const u8 *name, u64 nlen). */
FN_BEGIN mako_bmet_emit_counter_field
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_bmet_load_u64)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_prom_write_counter)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bmet_emit_counter_field

/* i64 mako_bmet_emit_gauge_field(MakoJsonWriter *w, const BatcherMetrics *m, u64 off,
 *                                const u8 *name, u64 nlen). */
FN_BEGIN mako_bmet_emit_gauge_field
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_bmet_load_u64)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_prom_write_gauge)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bmet_emit_gauge_field

/* i64 mako_bmet_export_unlabeled(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_unlabeled
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, #BMET_CH_OPENED
    ADR_PAGE(x3, L_bm_ch_open)
    ADD_PAGEOFF(x3, L_bm_ch_open)
    mov     x4, #L_bm_ch_open_len
    bl      SYM(mako_bmet_emit_counter_field)
    cbnz    x0, .Lbmeu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_CH_FULL_SUB
    ADR_PAGE(x3, L_bm_ch_fsub)
    ADD_PAGEOFF(x3, L_bm_ch_fsub)
    mov     x4, #L_bm_ch_fsub_len
    bl      SYM(mako_bmet_emit_counter_field)
    cbnz    x0, .Lbmeu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_CH_REPLAY
    ADR_PAGE(x3, L_bm_ch_repl)
    ADD_PAGEOFF(x3, L_bm_ch_repl)
    mov     x4, #L_bm_ch_repl_len
    bl      SYM(mako_bmet_emit_counter_field)
    cbnz    x0, .Lbmeu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_BLOB_USED_B
    ADR_PAGE(x3, L_bm_blob_ub)
    ADD_PAGEOFF(x3, L_bm_blob_ub)
    mov     x4, #L_bm_blob_ub_len
    bl      SYM(mako_bmet_emit_counter_field)
    cbnz    x0, .Lbmeu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_INPUT_B
    ADR_PAGE(x3, L_bm_in_b)
    ADD_PAGEOFF(x3, L_bm_in_b)
    mov     x4, #L_bm_in_b_len
    bl      SYM(mako_bmet_emit_counter_field)
    cbnz    x0, .Lbmeu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_OUTPUT_B
    ADR_PAGE(x3, L_bm_out_b)
    ADD_PAGEOFF(x3, L_bm_out_b)
    mov     x4, #L_bm_out_b_len
    bl      SYM(mako_bmet_emit_counter_field)
.Lbmeu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_unlabeled

/* i64 mako_bmet_export_ch_closed(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_ch_closed
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_bm_ch_cls)
    ADD_PAGEOFF(x1, L_bm_ch_cls)
    mov     x2, #L_bm_ch_cls_len
    bl      SYM(mako_bmet_write_type_counter)
    cbnz    x0, .Lbmec_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_CH_CLOSED + 0)
    ADR_PAGE(x3, L_bm_cls_0)
    ADD_PAGEOFF(x3, L_bm_cls_0)
    mov     x4, #L_bm_cls_0_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmec_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_CH_CLOSED + 8)
    ADR_PAGE(x3, L_bm_cls_1)
    ADD_PAGEOFF(x3, L_bm_cls_1)
    mov     x4, #L_bm_cls_1_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmec_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_CH_CLOSED + 16)
    ADR_PAGE(x3, L_bm_cls_2)
    ADD_PAGEOFF(x3, L_bm_cls_2)
    mov     x4, #L_bm_cls_2_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmec_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_CH_CLOSED + 24)
    ADR_PAGE(x3, L_bm_cls_3)
    ADD_PAGEOFF(x3, L_bm_cls_3)
    mov     x4, #L_bm_cls_3_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmec_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_CH_CLOSED + 32)
    ADR_PAGE(x3, L_bm_cls_4)
    ADD_PAGEOFF(x3, L_bm_cls_4)
    mov     x4, #L_bm_cls_4_len
    bl      SYM(mako_bmet_emit_sample_field)
.Lbmec_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_ch_closed

/* i64 mako_bmet_export_resets(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_resets
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_bm_rst)
    ADD_PAGEOFF(x1, L_bm_rst)
    mov     x2, #L_bm_rst_len
    bl      SYM(mako_bmet_write_type_counter)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 0)
    ADR_PAGE(x3, L_bm_rst_0)
    ADD_PAGEOFF(x3, L_bm_rst_0)
    mov     x4, #L_bm_rst_0_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 8)
    ADR_PAGE(x3, L_bm_rst_1)
    ADD_PAGEOFF(x3, L_bm_rst_1)
    mov     x4, #L_bm_rst_1_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 16)
    ADR_PAGE(x3, L_bm_rst_2)
    ADD_PAGEOFF(x3, L_bm_rst_2)
    mov     x4, #L_bm_rst_2_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 24)
    ADR_PAGE(x3, L_bm_rst_3)
    ADD_PAGEOFF(x3, L_bm_rst_3)
    mov     x4, #L_bm_rst_3_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 32)
    ADR_PAGE(x3, L_bm_rst_4)
    ADD_PAGEOFF(x3, L_bm_rst_4)
    mov     x4, #L_bm_rst_4_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmer_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_PIPE_RESET + 40)
    ADR_PAGE(x3, L_bm_rst_5)
    ADD_PAGEOFF(x3, L_bm_rst_5)
    mov     x4, #L_bm_rst_5_len
    bl      SYM(mako_bmet_emit_sample_field)
.Lbmer_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_resets

/* i64 mako_bmet_export_sub_da(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_sub_da
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_bm_sub)
    ADD_PAGEOFF(x1, L_bm_sub)
    mov     x2, #L_bm_sub_len
    bl      SYM(mako_bmet_write_type_counter)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_SUBMISSION + 0)
    ADR_PAGE(x3, L_bm_sub_0)
    ADD_PAGEOFF(x3, L_bm_sub_0)
    mov     x4, #L_bm_sub_0_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_SUBMISSION + 8)
    ADR_PAGE(x3, L_bm_sub_1)
    ADD_PAGEOFF(x3, L_bm_sub_1)
    mov     x4, #L_bm_sub_1_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_SUBMISSION + 16)
    ADR_PAGE(x3, L_bm_sub_2)
    ADD_PAGEOFF(x3, L_bm_sub_2)
    mov     x4, #L_bm_sub_2_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_da)
    ADD_PAGEOFF(x1, L_bm_da)
    mov     x2, #L_bm_da_len
    bl      SYM(mako_bmet_write_type_counter)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_DA_BYTES + 0)
    ADR_PAGE(x3, L_bm_da_0)
    ADD_PAGEOFF(x3, L_bm_da_0)
    mov     x4, #L_bm_da_0_len
    bl      SYM(mako_bmet_emit_sample_field)
    cbnz    x0, .Lbmesd_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BMET_DA_BYTES + 8)
    ADR_PAGE(x3, L_bm_da_1)
    ADD_PAGEOFF(x3, L_bm_da_1)
    mov     x4, #L_bm_da_1_len
    bl      SYM(mako_bmet_emit_sample_field)
.Lbmesd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_sub_da

/* i64 mako_bmet_export_gauges(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_gauges
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    mov     x1, #BMET_FLAGS
    bl      SYM(mako_bmet_load_u64)
    tst     x0, #BMET_FLAG_BALANCE_SET
    b.eq    .Lbmeg_pfr
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_BALANCE_GWEI
    ADR_PAGE(x3, L_bm_g_bal)
    ADD_PAGEOFF(x3, L_bm_g_bal)
    mov     x4, #L_bm_g_bal_len
    bl      SYM(mako_bmet_emit_gauge_field)
    cbnz    x0, .Lbmeg_ret
.Lbmeg_pfr:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_PENDING_FRAMES
    ADR_PAGE(x3, L_bm_g_pfr)
    ADD_PAGEOFF(x3, L_bm_g_pfr)
    mov     x4, #L_bm_g_pfr_len
    bl      SYM(mako_bmet_emit_gauge_field)
    cbnz    x0, .Lbmeg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_PENDING_BLOCKS
    ADR_PAGE(x3, L_bm_g_pbl)
    ADD_PAGEOFF(x3, L_bm_g_pbl)
    mov     x4, #L_bm_g_pbl_len
    bl      SYM(mako_bmet_emit_gauge_field)
    cbnz    x0, .Lbmeg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_IN_FLIGHT
    ADR_PAGE(x3, L_bm_g_inf)
    ADD_PAGEOFF(x3, L_bm_g_inf)
    mov     x4, #L_bm_g_inf_len
    bl      SYM(mako_bmet_emit_gauge_field)
    cbnz    x0, .Lbmeg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #BMET_L1_WS_ACTIVE
    ADR_PAGE(x3, L_bm_g_ws)
    ADD_PAGEOFF(x3, L_bm_g_ws)
    mov     x4, #L_bm_g_ws_len
    bl      SYM(mako_bmet_emit_gauge_field)
.Lbmeg_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_gauges

/* i64 mako_bmet_export_hists(MakoJsonWriter *w, const BatcherMetrics *m). */
FN_BEGIN mako_bmet_export_hists
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_bm_h_comp)
    ADD_PAGEOFF(x1, L_bm_h_comp)
    mov     x2, #L_bm_h_comp_len
    add     x3, x20, #BMET_H_COMP_RATIO
    bl      SYM(mako_prom_write_hist)
    cbnz    x0, .Lbmeh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_h_dur)
    ADD_PAGEOFF(x1, L_bm_h_dur)
    mov     x2, #L_bm_h_dur_len
    add     x3, x20, #BMET_H_CH_DUR
    bl      SYM(mako_prom_write_hist)
    cbnz    x0, .Lbmeh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_h_l2)
    ADD_PAGEOFF(x1, L_bm_h_l2)
    mov     x2, #L_bm_h_l2_len
    add     x3, x20, #BMET_H_L2_PER_CH
    bl      SYM(mako_prom_write_hist)
    cbnz    x0, .Lbmeh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_h_blobs)
    ADD_PAGEOFF(x1, L_bm_h_blobs)
    mov     x2, #L_bm_h_blobs_len
    add     x3, x20, #BMET_H_BLOBS_TX
    bl      SYM(mako_prom_write_hist)
    cbnz    x0, .Lbmeh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_bm_h_fill)
    ADD_PAGEOFF(x1, L_bm_h_fill)
    mov     x2, #L_bm_h_fill_len
    add     x3, x20, #BMET_H_BLOB_FILL
    bl      SYM(mako_prom_write_hist)
.Lbmeh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bmet_export_hists

/* i64 mako_bmet_export_prom(const BatcherMetrics *m, u8 *buf, u64 cap, u64 *out_len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Writes full Prometheus 0.0.4 exposition text. */
FN_BEGIN mako_bmet_export_prom
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* MakoJsonWriter w at [sp, #32..55] (24 bytes). */
    mov     x19, x0                     /* m */
    mov     x20, x3                     /* out_len */
    add     x0, sp, #32
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_unlabeled)
    cbnz    x0, .Lbmep_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_ch_closed)
    cbnz    x0, .Lbmep_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_resets)
    cbnz    x0, .Lbmep_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_sub_da)
    cbnz    x0, .Lbmep_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_gauges)
    cbnz    x0, .Lbmep_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bmet_export_hists)
    cbnz    x0, .Lbmep_ret
    ldr     x1, [sp, #(32 + JSON_W_LEN)]
    str     x1, [x20]
    mov     x0, #MAKO_OK
.Lbmep_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bmet_export_prom
