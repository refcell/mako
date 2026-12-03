/* Zero-alloc Prometheus text exposition 0.0.4 formatter in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

SECTION_RODATA
L_prom_type:     .ascii "# TYPE "
L_prom_cnt_s:    .ascii " counter\n"
L_prom_gag_s:    .ascii " gauge\n"
L_prom_hst_s:    .ascii " histogram\n"
L_prom_bkt_a:    .ascii "_bucket{le=\""
L_prom_bkt_b:    .ascii "\"} "
L_prom_inf:      .ascii "_bucket{le=\"+Inf\"} "
L_prom_sum:      .ascii "_sum "
L_prom_count:    .ascii "_count "

/* i64 mako_prom_write_i64(MakoJsonWriter *w, i64 val) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_prom_write_i64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* dec_buf=[sp,#32..55] */
    mov     x19, x0
    mov     x0, x1
    add     x1, sp, #32
    bl      SYM(mako_i64_to_dec)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_i64

/* i64 mako_prom_write_counter(MakoJsonWriter *w, const u8 *name, u64 nlen, u64 val)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits "# TYPE <name> counter\n<name> <val>\n". */
FN_BEGIN mako_prom_write_counter
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* name */
    mov     x21, x2                     /* nlen */
    mov     x22, x3                     /* val */
    ADR_PAGE(x1, L_prom_type)
    ADD_PAGEOFF(x1, L_prom_type)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_cnt_s)
    ADD_PAGEOFF(x1, L_prom_cnt_s)
    mov     x2, #9
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    mov     x1, #32                     /* ' ' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwc_ret
    mov     x0, x19
    mov     x1, #10                     /* '\n' */
    bl      SYM(mako_json_w_byte)
.Lpwc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_counter

/* i64 mako_prom_write_gauge(MakoJsonWriter *w, const u8 *name, u64 nlen, i64 val)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits "# TYPE <name> gauge\n<name> <val>\n". */
FN_BEGIN mako_prom_write_gauge
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x1, L_prom_type)
    ADD_PAGEOFF(x1, L_prom_type)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_gag_s)
    ADD_PAGEOFF(x1, L_prom_gag_s)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_prom_write_i64)
    cbnz    x0, .Lpwg_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lpwg_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_gauge

/* i64 mako_prom_write_bucket(MakoJsonWriter *w, const u8 *name, u64 nlen, u64 bound, u64 cnt)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits "<name>_bucket{le=\"<bound>\"} <cnt>\n". */
FN_BEGIN mako_prom_write_bucket
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x3                     /* bound */
    mov     x21, x4                     /* cnt */
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_bkt_a)
    ADD_PAGEOFF(x1, L_prom_bkt_a)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwb_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_bkt_b)
    ADD_PAGEOFF(x1, L_prom_bkt_b)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwb_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwb_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lpwb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_bucket

/* i64 mako_prom_write_hist_tail(MakoJsonWriter *w, const u8 *name, u64 nlen, const MakoHist *h)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits +Inf bucket, _sum, and _count lines. */
FN_BEGIN mako_prom_write_hist_tail
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* name */
    mov     x21, x2                     /* nlen */
    mov     x22, x3                     /* h */
    /* +Inf bucket */
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_inf)
    ADD_PAGEOFF(x1, L_prom_inf)
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ldr     x1, [x22, #128]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lpwht_ret
    /* _sum */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_sum)
    ADD_PAGEOFF(x1, L_prom_sum)
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ldr     x1, [x22, #HIST_SUM]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lpwht_ret
    /* _count */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_count)
    ADD_PAGEOFF(x1, L_prom_count)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    ldr     x1, [x22, #HIST_COUNT]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lpwht_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lpwht_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_hist_tail

/* i64 mako_prom_write_hist(MakoJsonWriter *w, const u8 *name, u64 nlen, const MakoHist *h)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits full Prometheus histogram exposition block. */
FN_BEGIN mako_prom_write_hist
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* name */
    mov     x21, x2                     /* nlen */
    mov     x22, x3                     /* h */
    ADR_PAGE(x1, L_prom_type)
    ADD_PAGEOFF(x1, L_prom_type)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwh_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_prom_hst_s)
    ADD_PAGEOFF(x1, L_prom_hst_s)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpwh_ret
    mov     x23, #0                     /* i = 0 */
.Lpwh_loop:
    cmp     x23, #HIST_NUM_BOUNDS
    b.hs    .Lpwh_tail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x22, x23, lsl #3]      /* bounds[i] */
    add     x5, x22, #HIST_BUCKETS
    ldr     x4, [x5, x23, lsl #3]       /* buckets[i] */
    bl      SYM(mako_prom_write_bucket)
    cbnz    x0, .Lpwh_ret
    add     x23, x23, #1
    b       .Lpwh_loop
.Lpwh_tail:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_prom_write_hist_tail)
.Lpwh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_prom_write_hist
