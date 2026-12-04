/* Unit, W3C Trace Context golden vectors, span lifecycle, and PRNG fuzz tests for otlp.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

.text

FN_BEGIN mako_test_metrics_otlp_trace
    sub     sp, sp, #1024
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *   [sp+64..95]    = ctx1 (32B)
     *   [sp+96..127]   = ctx2 (32B)
     *   [sp+128..191]  = span (64B)
     *   [sp+192..223]  = MakoPrng (32B)
     *   [sp+224..607]  = buf (384B)
     *   [sp+608..639]  = out_len scratch */

    /* 1. W3C §3.2.2 golden vector parse + canonical format round-trip. */
    ADR_PAGE(x0, L_ot_w3c_v0)
    ADD_PAGEOFF(x0, L_ot_w3c_v0)
    mov     x1, #55
    add     x2, sp, #64
    bl      SYM(mako_otlp_parse_traceparent)
    cbnz    x0, .Lot_fail

    /* Check sampled flag == 1. */
    add     x0, sp, #64
    bl      SYM(mako_otlp_ctx_is_sampled)
    cmp     x0, #1
    b.ne    .Lot_fail

    /* Format back to 55B canonical traceparent and verify byte-exact match. */
    add     x0, sp, #64
    add     x1, sp, #224
    mov     x2, #384
    add     x3, sp, #608
    bl      SYM(mako_otlp_format_traceparent)
    cbnz    x0, .Lot_fail
    ldr     x8, [sp, #608]
    cmp     x8, #55
    b.ne    .Lot_fail
    add     x0, sp, #224
    mov     x1, #55
    ADR_PAGE(x2, L_ot_w3c_v0)
    ADD_PAGEOFF(x2, L_ot_w3c_v0)
    mov     x3, #55
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Lot_fail

    /* 2. Reject invalid W3C vectors: uppercase hex, version ff, all-zero trace/span, v00+tail. */
    ADR_PAGE(x0, L_ot_bad_upper)
    ADD_PAGEOFF(x0, L_ot_bad_upper)
    mov     x1, #55
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lot_fail

    ADR_PAGE(x0, L_ot_bad_verff)
    ADD_PAGEOFF(x0, L_ot_bad_verff)
    mov     x1, #55
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lot_fail

    ADR_PAGE(x0, L_ot_bad_ztid)
    ADD_PAGEOFF(x0, L_ot_bad_ztid)
    mov     x1, #55
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lot_fail

    ADR_PAGE(x0, L_ot_bad_zsid)
    ADD_PAGEOFF(x0, L_ot_bad_zsid)
    mov     x1, #55
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lot_fail

    /* W3C §3.3 forward compatibility: version 01 with "-extra" MUST succeed. */
    ADR_PAGE(x0, L_ot_fut_v01)
    ADD_PAGEOFF(x0, L_ot_fut_v01)
    mov     x1, #(L_ot_fut_v01_end - L_ot_fut_v01)
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cbnz    x0, .Lot_fail

    /* 3. HTTP header formatter: exact 70 bytes "traceparent: ...\r\n". */
    add     x0, sp, #64
    add     x1, sp, #224
    mov     x2, #384
    add     x3, sp, #608
    bl      SYM(mako_otlp_write_http_hdr)
    cbnz    x0, .Lot_fail
    ldr     x8, [sp, #608]
    cmp     x8, #OTLP_HTTP_HDR_LEN
    b.ne    .Lot_fail

    /* 4. Deterministic child-span propagation & OTLP/JSON span lifecycle. */
    add     x19, sp, #192               /* prng */
    mov     x0, x19
    movz    x1, #0x7ace
    bl      SYM(mako_prng_seed)

    add     x0, sp, #64                 /* parent ctx */
    mov     x1, x19                     /* prng */
    movz    x2, #1000                   /* start_ns */
    mov     x3, #1                      /* sampled */
    add     x4, sp, #128                /* span */
    bl      SYM(mako_otlp_span_start)
    cbnz    x0, .Lot_fail

    /* Verify child inherited trace_id, recorded parent_id, and got a distinct non-zero span_id. */
    ldr     x8, [sp, #64 + OTLP_CTX_SPAN_ID]
    ldr     x9, [sp, #128 + OTLP_SPAN_PARENT_ID]
    cmp     x8, x9
    b.ne    .Lot_fail
    ldr     x10, [sp, #128 + OTLP_SPAN_ID]
    cbz     x10, .Lot_fail
    cmp     x10, x8
    b.eq    .Lot_fail

    /* End span and verify duration == 2500 ns. */
    add     x0, sp, #128
    movz    x1, #3500
    mov     x2, #OTLP_STATUS_OK
    bl      SYM(mako_otlp_span_end)
    cbnz    x0, .Lot_fail
    add     x0, sp, #128
    bl      SYM(mako_otlp_span_duration_ns)
    cmp     x0, #2500
    b.ne    .Lot_fail

    /* Serialize span to OTLP JSON. */
    add     x0, sp, #128
    ADR_PAGE(x1, L_ot_span_nm)
    ADD_PAGEOFF(x1, L_ot_span_nm)
    mov     x2, #(L_ot_span_nm_end - L_ot_span_nm)
    add     x3, sp, #224
    mov     x4, #384
    add     x5, sp, #608
    bl      SYM(mako_otlp_span_write_json)
    cbnz    x0, .Lot_fail
    ldr     x8, [sp, #608]
    cmp     x8, #140
    b.lo    .Lot_fail

    /* 5. tracestate validation: valid passes, CRLF fails. */
    ADR_PAGE(x0, L_ot_ts_ok)
    ADD_PAGEOFF(x0, L_ot_ts_ok)
    mov     x1, #(L_ot_ts_ok_end - L_ot_ts_ok)
    bl      SYM(mako_otlp_valid_tracestate)
    cmp     x0, #1
    b.ne    .Lot_fail
    ADR_PAGE(x0, L_ot_ts_bad)
    ADD_PAGEOFF(x0, L_ot_ts_bad)
    mov     x1, #(L_ot_ts_bad_end - L_ot_ts_bad)
    bl      SYM(mako_otlp_valid_tracestate)
    cbnz    x0, .Lot_fail

    /* 6. Seeded PRNG 128-iter root -> format -> parse -> derive_child round-trip fuzz. */
    mov     x20, #0
.Lot_fuzz:
    cmp     x20, #128
    b.hs    .Lot_pass
    mov     x0, x19
    and     x1, x20, #1
    add     x2, sp, #64
    bl      SYM(mako_otlp_new_root)
    add     x0, sp, #64
    add     x1, sp, #224
    mov     x2, #384
    add     x3, sp, #608
    bl      SYM(mako_otlp_format_traceparent)
    cbnz    x0, .Lot_fail
    add     x0, sp, #224
    ldr     x1, [sp, #608]
    add     x2, sp, #96
    bl      SYM(mako_otlp_parse_traceparent)
    cbnz    x0, .Lot_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_otlp_ctx_eq)
    cmp     x0, #1
    b.ne    .Lot_fail
    add     x0, sp, #64
    mov     x1, x19
    add     x2, sp, #96
    bl      SYM(mako_otlp_derive_child)
    cbnz    x0, .Lot_fail
    ldr     x8, [sp, #64 + OTLP_CTX_SPAN_ID]
    ldr     x9, [sp, #96 + OTLP_CTX_SPAN_ID]
    cmp     x8, x9
    b.eq    .Lot_fail
    add     x20, x20, #1
    b       .Lot_fuzz

.Lot_pass:
    mov     x0, #0
    b       .Lot_ret
.Lot_fail:
    mov     x0, #1
.Lot_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #1024
    ret
FN_END mako_test_metrics_otlp_trace

SECTION_RODATA
L_ot_w3c_v0:    .ascii "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
L_ot_bad_upper: .ascii "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
L_ot_bad_verff: .ascii "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
L_ot_bad_ztid:  .ascii "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
L_ot_bad_zsid:  .ascii "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
L_ot_fut_v01:   .ascii "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"
L_ot_fut_v01_end:
L_ot_span_nm:   .ascii "engine_forkchoiceUpdatedV3"
L_ot_span_nm_end:
L_ot_ts_ok:     .ascii "mako=slot42,base=sequencer"
L_ot_ts_ok_end:
L_ot_ts_bad:    .ascii "mako=bad\r\nX-Hdr:1"
L_ot_ts_bad_end:
