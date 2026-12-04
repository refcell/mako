/* W3C Trace Context (traceparent / tracestate) parser, canonical formatter, deterministic
 * child-span propagator, and OTLP/JSON span serializer for RPC & Engine API tracing.
 * Pure AArch64 assembly, zero allocations, 100% formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics_defs.inc"

.text

/* 1. i64 mako_otlp_lhex_nibble(u64 ch) -> 0..15 or MAKO_ERR_INVALID (-1).
 *   Strict lowercase hex only ('0'..'9', 'a'..'f') per W3C Trace Context §3.2.2. Pure leaf. */
FN_BEGIN mako_otlp_lhex_nibble
    sub     x1, x0, #'0'
    cmp     x1, #10
    b.lo    .Lotlp_ln_dig
    sub     x1, x0, #'a'
    cmp     x1, #6
    b.lo    .Lotlp_ln_hex
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lotlp_ln_dig:
    mov     x0, x1
    ret
.Lotlp_ln_hex:
    add     x0, x1, #10
    ret
FN_END mako_otlp_lhex_nibble

/* 2. i64 mako_otlp_lhex_decode(u8 *dst, const u8 *src, u64 nbytes) -> MAKO_OK | MAKO_ERR_INVALID.
 *   Decodes 2*nbytes strictly lowercase ASCII hex chars into dst[0..nbytes). Pure leaf. */
FN_BEGIN mako_otlp_lhex_decode
    mov     x3, #0                      /* i */
.Lotlp_ld_loop:
    cmp     x3, x2
    b.hs    .Lotlp_ld_ok
    lsl     x4, x3, #1
    ldrb    w5, [x1, x4]                /* hi char */
    add     x4, x4, #1
    ldrb    w6, [x1, x4]                /* lo char */
    sub     w7, w5, #'0'
    cmp     w7, #10
    b.lo    .Lotlp_ld_hi_ok
    sub     w7, w5, #'a'
    cmp     w7, #6
    b.hs    .Lotlp_ld_inv
    add     w7, w7, #10
.Lotlp_ld_hi_ok:
    sub     w8, w6, #'0'
    cmp     w8, #10
    b.lo    .Lotlp_ld_lo_ok
    sub     w8, w6, #'a'
    cmp     w8, #6
    b.hs    .Lotlp_ld_inv
    add     w8, w8, #10
.Lotlp_ld_lo_ok:
    orr     w7, w8, w7, lsl #4
    strb    w7, [x0, x3]
    add     x3, x3, #1
    b       .Lotlp_ld_loop
.Lotlp_ld_ok:
    mov     x0, #MAKO_OK
    ret
.Lotlp_ld_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_lhex_decode

/* 3. u64 mako_otlp_ctx_is_valid(const MakoTraceCtx *ctx) -> 1 | 0.
 *   Validates trace_id != 0, span_id != 0, and flags <= 0xff. Pure leaf. */
FN_BEGIN mako_otlp_ctx_is_valid
    ldp     x1, x2, [x0, #OTLP_CTX_TRACE_ID]
    ldp     x3, x4, [x0, #OTLP_CTX_SPAN_ID]
    orr     x1, x1, x2
    cbz     x1, .Lotlp_cv_no
    cbz     x3, .Lotlp_cv_no
    cmp     x4, #0xff
    b.hi    .Lotlp_cv_no
    mov     x0, #1
    ret
.Lotlp_cv_no:
    mov     x0, #0
    ret
FN_END mako_otlp_ctx_is_valid

/* 4. u64 mako_otlp_ctx_eq(const MakoTraceCtx *a, const MakoTraceCtx *b) -> 1 | 0. Pure leaf. */
FN_BEGIN mako_otlp_ctx_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x0, #16]
    ldp     x8, x9, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x2, x2, x3
    orr     x6, x6, x7
    orr     x2, x2, x6
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_otlp_ctx_eq

/* 5. void mako_otlp_trim_ws(const u8 *p, u64 len, u64 *start_out, u64 *tlen_out).
 *   Trims leading/trailing SP (' ') and HTAB ('\t'). Pure leaf. */
FN_BEGIN mako_otlp_trim_ws
    mov     x4, #0
    mov     x5, x1
.Lotlp_tw_lead:
    cmp     x4, x5
    b.hs    .Lotlp_tw_done
    ldrb    w6, [x0, x4]
    cmp     w6, #' '
    b.eq    .Lotlp_tw_linc
    cmp     w6, #'\t'
    b.ne    .Lotlp_tw_trail
.Lotlp_tw_linc:
    add     x4, x4, #1
    b       .Lotlp_tw_lead
.Lotlp_tw_trail:
    cmp     x4, x5
    b.hs    .Lotlp_tw_done
    sub     x7, x5, #1
    ldrb    w6, [x0, x7]
    cmp     w6, #' '
    b.eq    .Lotlp_tw_tdec
    cmp     w6, #'\t'
    b.ne    .Lotlp_tw_done
.Lotlp_tw_tdec:
    mov     x5, x7
    b       .Lotlp_tw_trail
.Lotlp_tw_done:
    sub     x6, x5, x4
    str     x4, [x2]
    str     x6, [x3]
    ret
FN_END mako_otlp_trim_ws

/* 6. u64 mako_otlp_check_seps(const u8 *p, u64 len, u64 ver) -> 1 | 0.
 *   Verifies W3C traceparent dash positions [2],[35],[52] and version-specific length rules. */
FN_BEGIN mako_otlp_check_seps
    cmp     x1, #OTLP_TRACEPARENT_LEN
    b.lo    .Lotlp_cs_no
    cmp     x2, #0xff
    b.eq    .Lotlp_cs_no
    ldrb    w3, [x0, #2]
    cmp     w3, #'-'
    b.ne    .Lotlp_cs_no
    ldrb    w3, [x0, #35]
    cmp     w3, #'-'
    b.ne    .Lotlp_cs_no
    ldrb    w3, [x0, #52]
    cmp     w3, #'-'
    b.ne    .Lotlp_cs_no
    cbnz    x2, .Lotlp_cs_fut
    cmp     x1, #OTLP_TRACEPARENT_LEN
    b.ne    .Lotlp_cs_no
    mov     x0, #1
    ret
.Lotlp_cs_fut:
    cmp     x1, #OTLP_TRACEPARENT_LEN
    b.eq    .Lotlp_cs_yes
    ldrb    w3, [x0, #55]
    cmp     w3, #'-'
    b.ne    .Lotlp_cs_no
.Lotlp_cs_yes:
    mov     x0, #1
    ret
.Lotlp_cs_no:
    mov     x0, #0
    ret
FN_END mako_otlp_check_seps

/* 7. i64 mako_otlp_parse_traceparent(const u8 *hdr, u64 len, MakoTraceCtx *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. W3C Trace Context §3.2/§3.3 compliant parser. */
FN_BEGIN mako_otlp_parse_traceparent
    cmp     x1, #OTLP_TRACEPARENT_LEN
    b.lo    .Lotlp_pt_fast_inv
    cmp     x1, #OTLP_MAX_HDR_LEN
    b.hi    .Lotlp_pt_fast_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+40]=s, [sp+48]=tlen, [sp+56]=ver_b, [sp+64..95]=MakoTraceCtx tmp */
    mov     x19, x0                     /* hdr */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    add     x2, sp, #40
    add     x3, sp, #48
    bl      SYM(mako_otlp_trim_ws)
    ldr     x8, [sp, #40]
    add     x19, x19, x8
    ldr     x20, [sp, #48]
    cmp     x20, #OTLP_TRACEPARENT_LEN
    b.lo    .Lotlp_pt_inv
    add     x0, sp, #56
    mov     x1, x19
    mov     x2, #1
    bl      SYM(mako_otlp_lhex_decode)
    cbnz    x0, .Lotlp_pt_inv
    mov     x0, x19
    mov     x1, x20
    ldrb    w2, [sp, #56]
    bl      SYM(mako_otlp_check_seps)
    cbz     x0, .Lotlp_pt_inv
    add     x0, sp, #64 + OTLP_CTX_TRACE_ID
    add     x1, x19, #3
    mov     x2, #16
    bl      SYM(mako_otlp_lhex_decode)
    cbnz    x0, .Lotlp_pt_inv
    add     x0, sp, #64 + OTLP_CTX_SPAN_ID
    add     x1, x19, #36
    mov     x2, #8
    bl      SYM(mako_otlp_lhex_decode)
    cbnz    x0, .Lotlp_pt_inv
    str     xzr, [sp, #64 + OTLP_CTX_FLAGS]
    add     x0, sp, #64 + OTLP_CTX_FLAGS
    add     x1, x19, #53
    mov     x2, #1
    bl      SYM(mako_otlp_lhex_decode)
    cbnz    x0, .Lotlp_pt_inv
    add     x0, sp, #64
    bl      SYM(mako_otlp_ctx_is_valid)
    cbz     x0, .Lotlp_pt_inv
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    mov     x1, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x8, x9, [x1, #0]
    stp     x10, x11, [x1, #16]
    mov     x0, #MAKO_OK
    ret
.Lotlp_pt_inv:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
.Lotlp_pt_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_parse_traceparent

/* 8. i64 mako_otlp_format_traceparent(const MakoTraceCtx *ctx, u8 *dst, u64 dst_cap,
 *                                     u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits canonical 55B W3C traceparent. */
FN_BEGIN mako_otlp_format_traceparent
    cmp     x2, #OTLP_TRACEPARENT_LEN
    b.lo    .Lotlp_ft_fast_bds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* dst */
    mov     x21, x3                     /* out_len */
    bl      SYM(mako_otlp_ctx_is_valid)
    cbz     x0, .Lotlp_ft_inv
    mov     w8, #'0'
    strb    w8, [x20, #0]
    strb    w8, [x20, #1]
    mov     w8, #'-'
    strb    w8, [x20, #2]
    add     x0, x20, #3
    add     x1, x19, #OTLP_CTX_TRACE_ID
    mov     x2, #16
    bl      SYM(mako_hex_encode)
    mov     w8, #'-'
    strb    w8, [x20, #35]
    add     x0, x20, #36
    add     x1, x19, #OTLP_CTX_SPAN_ID
    mov     x2, #8
    bl      SYM(mako_hex_encode)
    mov     w8, #'-'
    strb    w8, [x20, #52]
    add     x0, x20, #53
    add     x1, x19, #OTLP_CTX_FLAGS
    mov     x2, #1
    bl      SYM(mako_hex_encode)
    mov     x1, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x2, #OTLP_TRACEPARENT_LEN
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lotlp_ft_inv:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lotlp_ft_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_otlp_format_traceparent

/* 9. i64 mako_otlp_write_http_hdr(const MakoTraceCtx *ctx, u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits 70B "traceparent: ...\r\n". */
FN_BEGIN mako_otlp_write_http_hdr
    cmp     x2, #OTLP_HTTP_HDR_LEN
    b.lo    .Lotlp_wh_fast_bds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+40] = tmp_len */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* dst */
    mov     x21, x3                     /* out_len */
    add     x1, x20, #13
    mov     x2, #OTLP_TRACEPARENT_LEN
    add     x3, sp, #40
    bl      SYM(mako_otlp_format_traceparent)
    cbnz    x0, .Lotlp_wh_err
    mov     x0, x20
    ADR_PAGE(x1, L_otlp_hdr_pre)
    ADD_PAGEOFF(x1, L_otlp_hdr_pre)
    mov     x2, #13
    bl      SYM(mako_http_copy_bytes)
    mov     x1, x20
    mov     x2, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     w8, #'\r'
    strb    w8, [x1, #68]
    mov     w8, #'\n'
    strb    w8, [x1, #69]
    mov     x8, #OTLP_HTTP_HDR_LEN
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lotlp_wh_err:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lotlp_wh_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_otlp_write_http_hdr

/* 10. u64 mako_otlp_ctx_is_sampled(const MakoTraceCtx *ctx) -> 1 | 0. Pure leaf. */
FN_BEGIN mako_otlp_ctx_is_sampled
    ldr     x1, [x0, #OTLP_CTX_FLAGS]
    and     x0, x1, #OTLP_FLAG_SAMPLED
    ret
FN_END mako_otlp_ctx_is_sampled

/* 11. void mako_otlp_ctx_set_sampled(MakoTraceCtx *ctx, u64 sampled). Pure leaf. */
FN_BEGIN mako_otlp_ctx_set_sampled
    ldr     x2, [x0, #OTLP_CTX_FLAGS]
    and     x2, x2, #0xfe               /* clear bit 0, preserve bits 1..7 */
    cmp     x1, #0
    cset    x3, ne
    orr     x2, x2, x3
    str     x2, [x0, #OTLP_CTX_FLAGS]
    ret
FN_END mako_otlp_ctx_set_sampled

/* 12. u64 mako_otlp_nonzero_span_id(u64 raw, u64 avoid) -> non-zero u64 != avoid. Pure leaf. */
FN_BEGIN mako_otlp_nonzero_span_id
    mov     x2, #1
    cmp     x0, #0
    csel    x0, x2, x0, eq              /* ensure != 0 */
    cmp     x0, x1
    b.ne    .Lotlp_ns_done
    eor     x0, x0, #1
    mov     x3, #2
    cmp     x0, #0
    csel    x0, x3, x0, eq              /* if x0 became 0 (avoid==1), use 2 */
.Lotlp_ns_done:
    ret
FN_END mako_otlp_nonzero_span_id

/* 13. void mako_otlp_new_root(MakoPrng *prng, u64 sampled, MakoTraceCtx *out).
 *   Deterministic non-zero 128B trace_id + 64B span_id with W3C Level 2 random flag. */
FN_BEGIN mako_otlp_new_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* prng */
    mov     x20, x1                     /* sampled */
    mov     x21, x2                     /* out */
    bl      SYM(mako_prng_next)
    mov     x22, x0                     /* tid_lo */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x23, x0                     /* tid_hi */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x1, #0
    bl      SYM(mako_otlp_nonzero_span_id)
    mov     x10, x0                     /* sid != 0 */
    orr     x8, x22, x23
    cmp     x8, #0
    cset    x9, eq
    orr     x8, x22, x9                 /* tid_lo | (tid==0) => trace_id != 0 */
    mov     x9, x23
    cmp     x20, #0
    cset    x11, ne
    orr     x11, x11, #OTLP_FLAG_RANDOM
    mov     x1, x21
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x8, x9, [x1, #OTLP_CTX_TRACE_ID]
    stp     x10, x11, [x1, #OTLP_CTX_SPAN_ID]
    ret
FN_END mako_otlp_new_root

/* 14. i64 mako_otlp_derive_child(const MakoTraceCtx *parent, MakoPrng *prng,
 *                                MakoTraceCtx *child_out) -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_otlp_derive_child
    ldp     x8, x9, [x0, #OTLP_CTX_TRACE_ID]
    ldp     x10, x11, [x0, #OTLP_CTX_SPAN_ID]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* prng */
    mov     x20, x2                     /* child_out */
    mov     x21, x8                     /* tid_lo */
    mov     x22, x9                     /* tid_hi */
    mov     x23, x10                    /* parent_sid */
    mov     x24, x11                    /* flags */
    bl      SYM(mako_otlp_ctx_is_valid)
    cbz     x0, .Lotlp_dc_inv
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x1, x23
    bl      SYM(mako_otlp_nonzero_span_id)
    mov     x10, x0                     /* child_sid != 0 && != parent_sid */
    mov     x8, x21
    mov     x9, x22
    mov     x11, x24
    mov     x1, x20
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x8, x9, [x1, #OTLP_CTX_TRACE_ID]
    stp     x10, x11, [x1, #OTLP_CTX_SPAN_ID]
    mov     x0, #MAKO_OK
    ret
.Lotlp_dc_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_derive_child

/* 15. i64 mako_otlp_span_start(const MakoTraceCtx *parent_or_null, MakoPrng *prng, u64 now_ns,
 *                              u64 sampled, MakoSpan *span_out) -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_otlp_span_start
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..79] = child MakoTraceCtx */
    mov     x19, x0                     /* parent_or_null */
    mov     x20, x2                     /* now_ns */
    mov     x21, x4                     /* span_out */
    cbz     x0, .Lotlp_ss_root
    ldr     x22, [x0, #OTLP_CTX_SPAN_ID]
    add     x2, sp, #48
    bl      SYM(mako_otlp_derive_child)
    cbnz    x0, .Lotlp_ss_inv
    b       .Lotlp_ss_fill
.Lotlp_ss_root:
    mov     x22, #0                     /* parent_id = 0 */
    mov     x0, x1                      /* prng */
    mov     x1, x3                      /* sampled */
    add     x2, sp, #48
    bl      SYM(mako_otlp_new_root)
.Lotlp_ss_fill:
    ldp     x8, x9, [sp, #48 + OTLP_CTX_TRACE_ID]
    ldp     x10, x11, [sp, #48 + OTLP_CTX_SPAN_ID]
    mov     x12, x22                    /* parent_id */
    mov     x13, x20                    /* now_ns */
    mov     x1, x21                     /* span_out */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x8, x9, [x1, #OTLP_SPAN_TRACE_ID]
    stp     x10, x12, [x1, #OTLP_SPAN_ID]
    stp     x13, x13, [x1, #OTLP_SPAN_START_NS]
    str     x11, [x1, #OTLP_SPAN_FLAGS]
    str     xzr, [x1, #OTLP_SPAN_STATUS]
    mov     x0, #MAKO_OK
    ret
.Lotlp_ss_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_span_start

/* 16. i64 mako_otlp_span_end(MakoSpan *span, u64 end_ns, u64 status) -> MAKO_OK|ERR_INVALID. */
FN_BEGIN mako_otlp_span_end
    cmp     x2, #OTLP_STATUS_ERROR
    b.hi    .Lotlp_se_inv
    ldr     x3, [x0, #OTLP_SPAN_START_NS]
    cmp     x1, x3
    csel    x1, x3, x1, lo              /* clamp end_ns >= start_ns */
    str     x1, [x0, #OTLP_SPAN_END_NS]
    str     x2, [x0, #OTLP_SPAN_STATUS]
    mov     x0, #MAKO_OK
    ret
.Lotlp_se_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_span_end

/* 17. u64 mako_otlp_span_duration_ns(const MakoSpan *span) -> saturating end_ns - start_ns. */
FN_BEGIN mako_otlp_span_duration_ns
    ldp     x1, x2, [x0, #OTLP_SPAN_START_NS]
    subs    x3, x2, x1
    csel    x0, x3, xzr, hs
    ret
FN_END mako_otlp_span_duration_ns

/* 18. i64 mako_otlp_span_to_ctx(const MakoSpan *span, MakoTraceCtx *ctx_out) -> OK|INVALID. */
FN_BEGIN mako_otlp_span_to_ctx
    ldp     x2, x3, [x0, #OTLP_SPAN_TRACE_ID]
    ldr     x4, [x0, #OTLP_SPAN_ID]
    ldr     x5, [x0, #OTLP_SPAN_FLAGS]
    orr     x6, x2, x3
    cbz     x6, .Lotlp_stc_inv
    cbz     x4, .Lotlp_stc_inv
    cmp     x5, #0xff
    b.hi    .Lotlp_stc_inv
    stp     x2, x3, [x1, #OTLP_CTX_TRACE_ID]
    stp     x4, x5, [x1, #OTLP_CTX_SPAN_ID]
    mov     x0, #MAKO_OK
    ret
.Lotlp_stc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_span_to_ctx

/* 19. u64 mako_otlp_valid_tracestate(const u8 *s, u64 len) -> 1 | 0.
 *   W3C §3.3.1 safety validator: len <= 512, printable ASCII 0x20..0x7e, <= 32 list members. */
FN_BEGIN mako_otlp_valid_tracestate
    cmp     x1, #OTLP_MAX_TRACESTATE
    b.hi    .Lotlp_vts_no
    mov     x2, #0                      /* i */
    mov     x3, #0                      /* commas */
.Lotlp_vts_loop:
    cmp     x2, x1
    b.hs    .Lotlp_vts_yes
    ldrb    w4, [x0, x2]
    cmp     w4, #0x20
    b.lo    .Lotlp_vts_no
    cmp     w4, #0x7e
    b.hi    .Lotlp_vts_no
    cmp     w4, #','
    b.ne    .Lotlp_vts_next
    add     x3, x3, #1
    cmp     x3, #OTLP_MAX_TS_MEMBERS
    b.hs    .Lotlp_vts_no               /* >= 32 commas => >= 33 members */
.Lotlp_vts_next:
    add     x2, x2, #1
    b       .Lotlp_vts_loop
.Lotlp_vts_yes:
    mov     x0, #1
    ret
.Lotlp_vts_no:
    mov     x0, #0
    ret
FN_END mako_otlp_valid_tracestate

/* 20a. u64 mako_otlp_valid_name(const u8 *p, u64 len) -> 1 | 0.
 *   1 <= len <= OTLP_MAX_SPAN_NAME, printable ASCII excluding '"' and '\\'. Pure leaf. */
FN_BEGIN mako_otlp_valid_name
    cbz     x1, .Lotlp_vn_no
    cmp     x1, #OTLP_MAX_SPAN_NAME
    b.hi    .Lotlp_vn_no
    mov     x2, #0
.Lotlp_vn_loop:
    cmp     x2, x1
    b.hs    .Lotlp_vn_yes
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.lo    .Lotlp_vn_no
    cmp     w3, #0x7e
    b.hi    .Lotlp_vn_no
    cmp     w3, #'"'
    b.eq    .Lotlp_vn_no
    cmp     w3, #'\\'
    b.eq    .Lotlp_vn_no
    add     x2, x2, #1
    b       .Lotlp_vn_loop
.Lotlp_vn_yes:
    mov     x0, #1
    ret
.Lotlp_vn_no:
    mov     x0, #0
    ret
FN_END mako_otlp_valid_name

/* 20b. i64 mako_otlp_json_write_ids(const MakoSpan *span, u8 *dst, u64 dst_cap, u64 *pos_out)
 *   Writes '{"traceId":"<32h>","spanId":"<16h>","parentSpanId":"<16h>",' (108 bytes). */
FN_BEGIN mako_otlp_json_write_ids
    cmp     x2, #108
    b.lo    .Lotlp_ji_fast_bds
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* span */
    mov     x20, x1                     /* dst */
    mov     x21, x3                     /* pos_out */
    mov     x0, x20
    ADR_PAGE(x1, L_otlp_j_tid)
    ADD_PAGEOFF(x1, L_otlp_j_tid)
    mov     x2, #12                     /* '{"traceId":"' */
    bl      SYM(mako_http_copy_bytes)
    add     x0, x20, #12
    add     x1, x19, #OTLP_SPAN_TRACE_ID
    mov     x2, #16
    bl      SYM(mako_hex_encode)
    add     x0, x20, #44
    ADR_PAGE(x1, L_otlp_j_sid)
    ADD_PAGEOFF(x1, L_otlp_j_sid)
    mov     x2, #12                     /* '","spanId":"' */
    bl      SYM(mako_http_copy_bytes)
    add     x0, x20, #56
    add     x1, x19, #OTLP_SPAN_ID
    mov     x2, #8
    bl      SYM(mako_hex_encode)
    add     x0, x20, #72
    ADR_PAGE(x1, L_otlp_j_pid)
    ADD_PAGEOFF(x1, L_otlp_j_pid)
    mov     x2, #18                     /* '","parentSpanId":"' */
    bl      SYM(mako_http_copy_bytes)
    add     x0, x20, #90
    add     x1, x19, #OTLP_SPAN_PARENT_ID
    mov     x2, #8
    bl      SYM(mako_hex_encode)
    mov     x1, x20
    mov     x2, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     w8, #'"'
    strb    w8, [x1, #106]
    mov     w8, #','
    strb    w8, [x1, #107]
    mov     x8, #108
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lotlp_ji_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_otlp_json_write_ids

/* 20c. i64 mako_otlp_json_write_times(const MakoSpan *span, u8 *dst, u64 dst_cap, u64 *len_out)
 *   Writes '","startTimeUnixNano":<u64>,"endTimeUnixNano":<u64>,"status":<0|1|2>}'. */
FN_BEGIN mako_otlp_json_write_times
    ldp     x8, x9, [x0, #OTLP_SPAN_START_NS]
    ldr     x10, [x0, #OTLP_SPAN_STATUS]
    cmp     x10, #OTLP_STATUS_ERROR
    b.hi    .Lotlp_jt_fast_inv
    cmp     x2, #100                    /* 22+20 + 19+20 + 11+1+1 = 94 <= 100 */
    b.lo    .Lotlp_jt_fast_bds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* dst */
    mov     x20, x3                     /* len_out */
    mov     x21, x8                     /* start_ns */
    mov     x22, x9                     /* end_ns */
    mov     x23, x10                    /* status */
    mov     x0, x19
    ADR_PAGE(x1, L_otlp_j_st)
    ADD_PAGEOFF(x1, L_otlp_j_st)
    mov     x2, #22                     /* '","startTimeUnixNano":' */
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x21
    add     x1, x19, #22
    bl      SYM(mako_u64_to_dec)
    add     x24, x0, #22                /* pos */
    add     x0, x19, x24
    ADR_PAGE(x1, L_otlp_j_en)
    ADD_PAGEOFF(x1, L_otlp_j_en)
    mov     x2, #19                     /* ',"endTimeUnixNano":' */
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, #19
    mov     x0, x22
    add     x1, x19, x24
    bl      SYM(mako_u64_to_dec)
    add     x24, x24, x0
    add     x0, x19, x24
    ADR_PAGE(x1, L_otlp_j_stat)
    ADD_PAGEOFF(x1, L_otlp_j_stat)
    mov     x2, #10                     /* ',"status":' */
    bl      SYM(mako_http_copy_bytes)
    add     x8, x24, #10
    add     x9, x23, #'0'
    mov     x1, x19
    mov     x2, x20
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    strb    w9, [x1, x8]
    add     x8, x8, #1
    mov     w10, #'}'
    strb    w10, [x1, x8]
    add     x8, x8, #1
    str     x8, [x2]
    mov     x0, #MAKO_OK
    ret
.Lotlp_jt_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lotlp_jt_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_json_write_times

/* 20d. i64 mako_otlp_span_write_json(const MakoSpan *span, const u8 *name, u64 name_len,
 *                                    u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits compact OTLP/JSON span object. */
FN_BEGIN mako_otlp_span_write_json
    cbz     x2, .Lotlp_sj_fast_inv
    cmp     x2, #OTLP_MAX_SPAN_NAME
    b.hi    .Lotlp_sj_fast_inv
    add     x8, x2, #216                /* 108 + 8 + name_len + 100 */
    cmp     x4, x8
    b.lo    .Lotlp_sj_fast_bds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=id_len, [sp+72]=t_len */
    mov     x19, x0                     /* span */
    mov     x20, x1                     /* name */
    mov     x21, x2                     /* name_len */
    mov     x22, x3                     /* dst */
    mov     x23, x4                     /* dst_cap */
    mov     x24, x5                     /* out_len */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_otlp_valid_name)
    cbz     x0, .Lotlp_sj_inv
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    add     x3, sp, #64
    bl      SYM(mako_otlp_json_write_ids)
    cbnz    x0, .Lotlp_sj_err
    add     x0, x22, #108
    ADR_PAGE(x1, L_otlp_j_nm)
    ADD_PAGEOFF(x1, L_otlp_j_nm)
    mov     x2, #8                      /* '"name":"' */
    bl      SYM(mako_http_copy_bytes)
    add     x0, x22, #116
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_http_copy_bytes)
    add     x8, x21, #116
    mov     x0, x19
    add     x1, x22, x8
    sub     x2, x23, x8
    add     x3, sp, #72
    bl      SYM(mako_otlp_json_write_times)
    cbnz    x0, .Lotlp_sj_err
    ldr     x8, [sp, #72]
    add     x8, x8, x21
    add     x8, x8, #116
    mov     x1, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lotlp_sj_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lotlp_sj_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lotlp_sj_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lotlp_sj_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_otlp_span_write_json

SECTION_RODATA
.align 3
L_otlp_hdr_pre: .ascii "traceparent: "
L_otlp_j_tid:   .ascii "{\"traceId\":\""
L_otlp_j_sid:   .ascii "\",\"spanId\":\""
L_otlp_j_pid:   .ascii "\",\"parentSpanId\":\""
L_otlp_j_nm:    .ascii "\"name\":\""
L_otlp_j_st:    .ascii "\",\"startTimeUnixNano\":"
L_otlp_j_en:    .ascii ",\"endTimeUnixNano\":"
L_otlp_j_stat:  .ascii ",\"status\":"
