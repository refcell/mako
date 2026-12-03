/* WHATWG HTML §9.2 Server-Sent Events (text/event-stream) zero-alloc encoder & line parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
L_sse_http_hdr:
    .ascii "HTTP/1.1 200 OK\r\n"
    .ascii "Content-Type: text/event-stream\r\n"
    .ascii "Cache-Control: no-cache\r\n"
    .ascii "Connection: keep-alive\r\n\r\n"
L_sse_k_ev:      .ascii "event"
L_sse_k_id:      .ascii "id"
L_sse_k_data:    .ascii "data"
L_sse_k_retry:   .ascii "retry: "
L_sse_sep:       .ascii ": "

.text

/* 1. u64 mako_sse_no_ctl(const u8 *p, u64 n) -> 1 iff p[0..n) has no '\r', '\n', or '\0'. Leaf. */
FN_BEGIN mako_sse_no_ctl
    mov     x2, #0
.Lsse_nc_loop:
    cmp     x2, x1
    b.hs    .Lsse_nc_ok
    ldrb    w3, [x0, x2]
    cbz     w3, .Lsse_nc_bad
    cmp     w3, #10
    b.eq    .Lsse_nc_bad
    cmp     w3, #13
    b.eq    .Lsse_nc_bad
    add     x2, x2, #1
    b       .Lsse_nc_loop
.Lsse_nc_ok:
    mov     x0, #1
    ret
.Lsse_nc_bad:
    mov     x0, #0
    ret
FN_END mako_sse_no_ctl

/* 2. i64 mako_sse_write_resp_hdr(u8 *dst, u64 cap) -> 101 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_sse_write_resp_hdr
    cmp     x1, #SSE_RESP_HDR_LEN
    b.lo    .Lsse_rh_oob
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, L_sse_http_hdr)
    ADD_PAGEOFF(x1, L_sse_http_hdr)
    mov     x2, #SSE_RESP_HDR_LEN
    bl      SYM(mako_http_copy_bytes)
    mov     x0, #SSE_RESP_HDR_LEN
    ldp     x29, x30, [sp], #16
    ret
.Lsse_rh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sse_write_resp_hdr

/* 3. i64 mako_sse_write_comment(MakoJsonWriter *w, const u8 *msg, u64 len)
 * -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits ": <msg>\n". */
FN_BEGIN mako_sse_write_comment
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_sse_no_ctl)
    cbz     x0, .Lsse_wc_inv
    mov     x0, x19
    ADR_PAGE(x1, L_sse_sep)
    ADD_PAGEOFF(x1, L_sse_sep)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wc_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wc_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
    b       .Lsse_wc_ret
.Lsse_wc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsse_wc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sse_write_comment

/* 4. i64 mako_sse_write_field(MakoJsonWriter *w, const u8 *key, u64 klen,
 *                             const u8 *val, u64 vlen)
 * -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits "<key>: <val>\n". */
FN_BEGIN mako_sse_write_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* key */
    mov     x21, x2                         /* klen */
    mov     x22, x3                         /* val */
    mov     x23, x4                         /* vlen */
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_sse_no_ctl)
    cbz     x0, .Lsse_wf_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wf_ret
    mov     x0, x19
    ADR_PAGE(x1, L_sse_sep)
    ADD_PAGEOFF(x1, L_sse_sep)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wf_ret
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wf_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
    b       .Lsse_wf_ret
.Lsse_wf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsse_wf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sse_write_field

/* 5. i64 mako_sse_write_retry(MakoJsonWriter *w, u64 retry_ms) -> MAKO_OK or ERR_BOUNDS. */
FN_BEGIN mako_sse_write_retry
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_sse_k_retry)
    ADD_PAGEOFF(x1, L_sse_k_retry)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsse_wr_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lsse_wr_ret
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_json_w_byte)
.Lsse_wr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sse_write_retry

/* 6. i64 mako_sse_write_event(MakoJsonWriter *w, const u8 *ev, u64 ev_len,
 *                             const u8 *id, u64 id_len, const u8 *data, u64 data_len)
 * -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Emits optional event:, optional id:, data:, and terminating blank line '\n'. */
FN_BEGIN mako_sse_write_event
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* ev */
    mov     x21, x2                         /* ev_len */
    mov     x22, x3                         /* id */
    mov     x23, x4                         /* id_len */
    mov     x24, x5                         /* data */
    mov     x25, x6                         /* data_len */
    cbz     x21, .Lsse_we_id
    mov     x0, x19
    ADR_PAGE(x1, L_sse_k_ev)
    ADD_PAGEOFF(x1, L_sse_k_ev)
    mov     x2, #5
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_sse_write_field)
    cbnz    x0, .Lsse_we_ret
.Lsse_we_id:
    cbz     x23, .Lsse_we_data
    mov     x0, x19
    ADR_PAGE(x1, L_sse_k_id)
    ADD_PAGEOFF(x1, L_sse_k_id)
    mov     x2, #2
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_sse_write_field)
    cbnz    x0, .Lsse_we_ret
.Lsse_we_data:
    mov     x0, x19
    ADR_PAGE(x1, L_sse_k_data)
    ADD_PAGEOFF(x1, L_sse_k_data)
    mov     x2, #4
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_sse_write_field)
    cbnz    x0, .Lsse_we_ret
    mov     x0, x19
    mov     x1, #10                         /* blank line dispatches event */
    bl      SYM(mako_json_w_byte)
.Lsse_we_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sse_write_event

/* 7. i64 mako_sse_find_eol(const u8 *buf, u64 len, u64 *line_len_out)
 * -> consumed bytes (1..len) or MAKO_ERR_BOUNDS (incomplete line).
 * Handles WHATWG §9.2.6 '\r\n', '\n', and non-trailing '\r'. Pure leaf. */
FN_BEGIN mako_sse_find_eol
    mov     x3, #0
.Lsse_fe_loop:
    cmp     x3, x1
    b.hs    .Lsse_fe_oob
    ldrb    w4, [x0, x3]
    cmp     w4, #10                         /* '\n' */
    b.eq    .Lsse_fe_lf
    cmp     w4, #13                         /* '\r' */
    b.eq    .Lsse_fe_cr
    add     x3, x3, #1
    b       .Lsse_fe_loop
.Lsse_fe_lf:
    str     x3, [x2]
    add     x0, x3, #1
    ret
.Lsse_fe_cr:
    add     x5, x3, #1
    cmp     x5, x1
    b.hs    .Lsse_fe_oob                    /* lone trailing '\r' waits for possible '\n' */
    ldrb    w6, [x0, x5]
    cmp     w6, #10
    b.ne    .Lsse_fe_cr_only
    str     x3, [x2]
    add     x0, x3, #2
    ret
.Lsse_fe_cr_only:
    str     x3, [x2]
    mov     x0, x5
    ret
.Lsse_fe_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sse_find_eol

/* 8. u64 mako_sse_split_colon(const u8 *line, u64 llen, u64 *val_off_out, u64 *val_len_out)
 * -> colon_pos (0..llen). Strips one optional leading ' ' after ':' per WHATWG §9.2.6. Leaf. */
FN_BEGIN mako_sse_split_colon
    mov     x4, #0
.Lsse_sc_loop:
    cmp     x4, x1
    b.hs    .Lsse_sc_none
    ldrb    w5, [x0, x4]
    cmp     w5, #58                         /* ':' */
    b.eq    .Lsse_sc_hit
    add     x4, x4, #1
    b       .Lsse_sc_loop
.Lsse_sc_hit:
    add     x6, x4, #1                      /* voff = colon + 1 */
    cmp     x6, x1
    b.hs    .Lsse_sc_empty
    ldrb    w7, [x0, x6]
    cmp     w7, #32                         /* strip at most one ' ' */
    b.ne    .Lsse_sc_store
    add     x6, x6, #1
.Lsse_sc_store:
    sub     x8, x1, x6
    str     x6, [x2]
    str     x8, [x3]
    mov     x0, x4
    ret
.Lsse_sc_empty:
    str     x1, [x2]
    str     xzr, [x3]
    mov     x0, x4
    ret
.Lsse_sc_none:
    str     x1, [x2]
    str     xzr, [x3]
    mov     x0, x1
    ret
FN_END mako_sse_split_colon

/* 9. u64 mako_sse_classify_field(const u8 *name, u64 nlen) -> SSE_FLD_* (2..6). Pure leaf. */
FN_BEGIN mako_sse_classify_field
    cmp     x1, #2
    b.eq    .Lsse_cf_id
    cmp     x1, #4
    b.eq    .Lsse_cf_data
    cmp     x1, #5
    b.eq    .Lsse_cf_5
    mov     x0, #SSE_FLD_UNKNOWN
    ret
.Lsse_cf_id:
    ldrb    w2, [x0, #0]
    cmp     w2, #'i'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #1]
    cmp     w2, #'d'
    b.ne    .Lsse_cf_unk
    mov     x0, #SSE_FLD_ID
    ret
.Lsse_cf_data:
    ldrb    w2, [x0, #0]
    cmp     w2, #'d'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #1]
    cmp     w2, #'a'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #2]
    cmp     w2, #'t'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #3]
    cmp     w2, #'a'
    b.ne    .Lsse_cf_unk
    mov     x0, #SSE_FLD_DATA
    ret
.Lsse_cf_5:
    ldrb    w2, [x0, #0]
    cmp     w2, #'e'
    b.eq    .Lsse_cf_ev
    cmp     w2, #'r'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #1]
    cmp     w2, #'e'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #2]
    cmp     w2, #'t'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #3]
    cmp     w2, #'r'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #4]
    cmp     w2, #'y'
    b.ne    .Lsse_cf_unk
    mov     x0, #SSE_FLD_RETRY
    ret
.Lsse_cf_ev:
    ldrb    w2, [x0, #1]
    cmp     w2, #'v'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #2]
    cmp     w2, #'e'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #3]
    cmp     w2, #'n'
    b.ne    .Lsse_cf_unk
    ldrb    w2, [x0, #4]
    cmp     w2, #'t'
    b.ne    .Lsse_cf_unk
    mov     x0, #SSE_FLD_EVENT
    ret
.Lsse_cf_unk:
    mov     x0, #SSE_FLD_UNKNOWN
    ret
FN_END mako_sse_classify_field

/* 10. i64 mako_sse_parse_line(const u8 *buf, u64 len, MakoSseField *out)
 * -> consumed bytes (1..len) or MAKO_ERR_BOUNDS (incomplete line). */
FN_BEGIN mako_sse_parse_line
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* locals: line_len=[sp,#64], val_off=[sp,#72], val_len=[sp,#80], retry_out=[sp,#88] */
    mov     x19, x0                         /* buf */
    mov     x20, x2                         /* out */
    add     x2, sp, #64
    bl      SYM(mako_sse_find_eol)
    cmp     x0, #0
    b.lt    .Lsse_pl_err
    mov     x21, x0                         /* consumed */
    ldr     x22, [sp, #64]                  /* line_len */
    cbnz    x22, .Lsse_pl_nonempty
    /* Empty line -> SSE_FLD_DISPATCH */
    mov     x2, #SSE_FLD_DISPATCH
    mov     x3, x19
    mov     x4, #0
    mov     x5, #0
    b       .Lsse_pl_store
.Lsse_pl_nonempty:
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #72
    add     x3, sp, #80
    bl      SYM(mako_sse_split_colon)
    mov     x23, x0                         /* colon_pos */
    ldr     x24, [sp, #72]                  /* val_off */
    ldr     x22, [sp, #80]                  /* val_len */
    cbnz    x23, .Lsse_pl_field
    /* Leading ':' -> comment */
    mov     x2, #SSE_FLD_COMMENT
    add     x3, x19, x24
    mov     x4, x22
    mov     x5, #0
    b       .Lsse_pl_store
.Lsse_pl_field:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_sse_classify_field)
    mov     x23, x0                         /* kind */
    cmp     x23, #SSE_FLD_RETRY
    b.ne    .Lsse_pl_nonretry
    /* Parse decimal retry_ms; invalid non-decimal retry lines are ignored per WHATWG §9.2.6 */
    add     x0, x19, x24
    mov     x1, x22
    add     x2, sp, #88
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lsse_pl_bad_retry
    mov     x2, #SSE_FLD_RETRY
    add     x3, x19, x24
    mov     x4, x22
    ldr     x5, [sp, #88]
    b       .Lsse_pl_store
.Lsse_pl_bad_retry:
    mov     x2, #SSE_FLD_UNKNOWN
    add     x3, x19, x24
    mov     x4, x22
    mov     x5, #0
    b       .Lsse_pl_store
.Lsse_pl_nonretry:
    mov     x2, x23
    add     x3, x19, x24
    mov     x4, x22
    mov     x5, #0
.Lsse_pl_store:
    mov     x0, x21                         /* return consumed */
    mov     x1, x20                         /* out */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x1, #SSE_F_KIND]
    stp     x4, x5, [x1, #SSE_F_VAL_LEN]
    ret
.Lsse_pl_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_sse_parse_line
