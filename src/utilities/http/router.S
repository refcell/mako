/* Zero-alloc HTTP/1.1 route table & middleware dispatcher (exact/prefix/:param matching,
 * method bitmask, RFC 9110 405 Allow: generation, 404/CORS/Auth/GZIP glue). Pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "http_defs.inc"

.text

/* 1. u64 mako_rtr_method_bit(u64 method) -> 1(GET), 2(POST), 4(OPTIONS), 8(HEAD), else 0. */
FN_BEGIN mako_rtr_method_bit
    cmp     x0, #HTTP_METHOD_GET
    b.lo    .Lrmb_zero
    cmp     x0, #HTTP_METHOD_HEAD
    b.hi    .Lrmb_zero
    sub     x1, x0, #1
    mov     x2, #1
    lsl     x0, x2, x1
    ret
.Lrmb_zero:
    mov     x0, #0
    ret
FN_END mako_rtr_method_bit

/* 2. u64 mako_rtr_strip_query(const u8 *path, u64 plen) -> idx of '?' or plen. Pure leaf. */
FN_BEGIN mako_rtr_strip_query
    mov     x2, #0
.Lrsq_loop:
    cmp     x2, x1
    b.hs    .Lrsq_done
    ldrb    w3, [x0, x2]
    cmp     w3, #'?'
    b.eq    .Lrsq_done
    add     x2, x2, #1
    b       .Lrsq_loop
.Lrsq_done:
    mov     x0, x2
    ret
FN_END mako_rtr_strip_query

/* 3. u64 mako_rtr_match_exact(const u8 *pat, u64 pat_len, const u8 *path, u64 path_len) -> 0|1. */
FN_BEGIN mako_rtr_match_exact
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_msel_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rtr_match_exact

/* 4. u64 mako_rtr_match_prefix(const u8 *pat, u64 pat_len, const u8 *path, u64 path_len)
 *    -> 1 iff segment-safe prefix match (path == pat or pat ends '/' or path[pat_len] == '/'). */
FN_BEGIN mako_rtr_match_prefix
    cbz     x1, .Lrmp_no
    cmp     x3, x1
    b.lo    .Lrmp_no
    /* Hoist boundary byte checks before prologue stp. */
    mov     x4, #1                      /* ok if path_len == pat_len */
    cmp     x3, x1
    b.eq    .Lrmp_cmp
    sub     x5, x1, #1
    ldrb    w6, [x0, x5]                /* pat[pat_len - 1] */
    cmp     w6, #'/'
    b.eq    .Lrmp_cmp
    ldrb    w7, [x2, x1]                /* path[pat_len] */
    cmp     w7, #'/'
    b.ne    .Lrmp_no
.Lrmp_cmp:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1                      /* compare first pat_len bytes */
    bl      SYM(mako_msel_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lrmp_no:
    mov     x0, #0
    ret
FN_END mako_rtr_match_prefix

/* 5. u64 mako_rtr_next_seg(const u8 *s, u64 slen, u64 pos) -> idx of next '/' or slen. Leaf. */
FN_BEGIN mako_rtr_next_seg
.Lrns_loop:
    cmp     x2, x1
    b.hs    .Lrns_done
    ldrb    w3, [x0, x2]
    cmp     w3, #'/'
    b.eq    .Lrns_done
    add     x2, x2, #1
    b       .Lrns_loop
.Lrns_done:
    mov     x0, x2
    ret
FN_END mako_rtr_next_seg

/* 6. u64 mako_rtr_peek_seg_byte(const u8 *s, u64 pos) -> byte value [0..255]. Pure leaf. */
FN_BEGIN mako_rtr_peek_seg_byte
    ldrb    w0, [x0, x1]
    ret
FN_END mako_rtr_peek_seg_byte

/* 7a. u64 mako_rtr_match_seg(const u8 *pseg, u64 plen, const u8 *qseg, u64 qlen,
 *                            u8 *params_out, u64 *nparams_io) -> 0 | 1. */
FN_BEGIN mako_rtr_match_seg
    cbz     x1, .Lrms_no
    ldrb    w9, [x0]
    cmp     w9, #':'
    b.eq    .Lrms_cap
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_msel_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lrms_cap:
    cmp     x1, #2                      /* need at least ":x" */
    b.lo    .Lrms_no
    ldr     x10, [x5]
    cmp     x10, #ROUTER_MAX_PARAMS
    b.hs    .Lrms_no
    add     x11, x4, x10, lsl #4
    stp     x2, x3, [x11]
    add     x10, x10, #1
    str     x10, [x5]
    mov     x0, #1
    ret
.Lrms_no:
    mov     x0, #0
    ret
FN_END mako_rtr_match_seg

/* 7b. u64 mako_rtr_match_param(const u8 *pat, u64 pat_len, const u8 *path, u64 path_len,
 *                              u8 *params_out, u64 *nparams_out) -> 0 | 1. */
FN_BEGIN mako_rtr_match_param
    cmp     x1, #ROUTER_MAX_PATH
    b.hi    .Lrmpm_no
    cmp     x3, #ROUTER_MAX_PATH
    b.hi    .Lrmpm_no
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* pat */
    mov     x20, x1                     /* pat_len */
    mov     x21, x2                     /* path */
    mov     x22, x3                     /* path_len */
    mov     x23, x4                     /* params_out */
    mov     x24, x5                     /* nparams_out */
    mov     x25, #0                     /* ppos */
    mov     x26, #0                     /* qpos */
    str     xzr, [sp, #96]              /* local nparams = 0 */
.Lrmpm_loop:
    cmp     x25, x20
    b.hs    .Lrmpm_end
    cmp     x26, x22
    b.hs    .Lrmpm_fail
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_rtr_peek_seg_byte)
    mov     x27, x0                     /* pb */
    mov     x0, x21
    mov     x1, x26
    bl      SYM(mako_rtr_peek_seg_byte)
    cmp     x27, #'/'
    b.eq    .Lrmpm_slash
    cmp     x0, #'/'
    b.eq    .Lrmpm_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x25
    bl      SYM(mako_rtr_next_seg)
    cmp     x0, x25
    b.ls    .Lrmpm_fail
    mov     x27, x0                     /* pend */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x26
    bl      SYM(mako_rtr_next_seg)
    cmp     x0, x26
    b.ls    .Lrmpm_fail
    mov     x28, x0                     /* qend */
    add     x0, x19, x25
    sub     x1, x27, x25
    add     x2, x21, x26
    sub     x3, x28, x26
    mov     x4, x23
    add     x5, sp, #96
    bl      SYM(mako_rtr_match_seg)
    cbz     x0, .Lrmpm_fail
    mov     x25, x27
    mov     x26, x28
    b       .Lrmpm_loop
.Lrmpm_slash:
    cmp     x0, #'/'
    b.ne    .Lrmpm_fail
    add     x25, x25, #1
    add     x26, x26, #1
    b       .Lrmpm_loop
.Lrmpm_end:
    cmp     x26, x22
    b.ne    .Lrmpm_fail
    ldr     x6, [sp, #96]
    mov     x5, x24
    mov     x0, #1
    b       .Lrmpm_ep
.Lrmpm_fail:
    mov     x0, #0
.Lrmpm_ep:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    cbz     x0, .Lrmpm_no
    str     x6, [x5]
    ret
.Lrmpm_no:
    mov     x0, #0
    ret
FN_END mako_rtr_match_param

/* 8. void mako_rtr_init(MakoHttpRouter *rtr). Pure leaf. */
FN_BEGIN mako_rtr_init
    stp     xzr, xzr, [x0, #ROUTER_COUNT]
    ret
FN_END mako_rtr_init

/* 9. i64 mako_rtr_add(MakoHttpRouter *rtr, const MakoRouteEntry *entry)
 *    -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Pure leaf. */
FN_BEGIN mako_rtr_add
    ldp     x2, x3, [x1, #ROUTE_PAT_PTR]
    cbz     x3, .Lra_inv
    cmp     x3, #ROUTER_MAX_PATH
    b.hi    .Lra_inv
    ldp     x4, x5, [x1, #ROUTE_METHODS]
    cbz     x4, .Lra_inv
    cmp     x4, #ROUTER_M_ALL
    b.hi    .Lra_inv
    cmp     x5, #ROUTER_MODE_PARAM
    b.hi    .Lra_inv
    ldr     x6, [x0, #ROUTER_COUNT]
    cmp     x6, #ROUTER_MAX_ROUTES
    b.hs    .Lra_full
    ldp     x7, x8, [x1, #ROUTE_MW_FLAGS]
    mov     x9, #ROUTE_ENTRY_SIZE
    mul     x10, x6, x9
    add     x10, x10, #ROUTER_ENTRIES
    add     x11, x0, x10
    stp     x2, x3, [x11, #ROUTE_PAT_PTR]
    stp     x4, x5, [x11, #ROUTE_METHODS]
    stp     x7, x8, [x11, #ROUTE_MW_FLAGS]
    add     x6, x6, #1
    str     x6, [x0, #ROUTER_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lra_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lra_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_rtr_add

/* 10. u64 mako_rtr_match_entry(const MakoRouteEntry *e, const u8 *path, u64 path_len,
 *                              u8 *params_out, u64 *nparams_out) -> 0 | 1. */
FN_BEGIN mako_rtr_match_entry
    ldp     x9, x10, [x0, #ROUTE_PAT_PTR]
    ldr     x11, [x0, #ROUTE_MODE]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4                     /* nparams_out */
    cmp     x11, #ROUTER_MODE_EXACT
    b.eq    .Lrme_exact
    cmp     x11, #ROUTER_MODE_PREFIX
    b.eq    .Lrme_pfx
    cmp     x11, #ROUTER_MODE_PARAM
    b.ne    .Lrme_no
    mov     x5, x4
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x0, x9
    mov     x1, x10
    bl      SYM(mako_rtr_match_param)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lrme_exact:
    mov     x3, x2
    mov     x2, x1
    mov     x0, x9
    mov     x1, x10
    bl      SYM(mako_rtr_match_exact)
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x4]
    ret
.Lrme_pfx:
    mov     x3, x2
    mov     x2, x1
    mov     x0, x9
    mov     x1, x10
    bl      SYM(mako_rtr_match_prefix)
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x4]
    ret
.Lrme_no:
    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rtr_match_entry

/* 11. u64 mako_rtr_match(const MakoHttpRouter *rtr, u64 method, const u8 *raw_path,
 *                        u64 raw_len, MakoRouteMatch *out) -> 0 (match) | 404 | 405. */
FN_BEGIN mako_rtr_match
    ldr     x9, [x0, #ROUTER_COUNT]
    cmp     x9, #ROUTER_MAX_ROUTES
    b.hi    .Lrm_404_fast
    cmp     x3, #ROUTER_MAX_PATH
    b.hi    .Lrm_404_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* rtr */
    mov     x20, x2                     /* raw_path */
    mov     x21, x4                     /* out */
    mov     x22, x9                     /* count <= 32 */
    mov     x24, x3                     /* save raw_len across bl */
    mov     x0, x1
    bl      SYM(mako_rtr_method_bit)
    mov     x23, x0                     /* req_mbit */
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_rtr_strip_query)
    mov     x24, x0                     /* clean_len */
    mov     x25, #0                     /* idx */
    mov     x26, #0                     /* allow_mask */
.Lrm_loop:
    cmp     x25, x22
    b.hs    .Lrm_nomatch
    mov     x10, #ROUTE_ENTRY_SIZE
    mul     x11, x25, x10
    add     x11, x11, #ROUTER_ENTRIES
    add     x27, x19, x11               /* &rtr->entries[idx] */
    mov     x0, x27
    mov     x1, x20
    mov     x2, x24
    add     x3, x21, #RMATCH_PARAMS
    add     x4, sp, #96                 /* local nparams */
    bl      SYM(mako_rtr_match_entry)
    cbz     x0, .Lrm_next
    ldr     x12, [x27, #ROUTE_METHODS]
    orr     x26, x26, x12
    tst     x12, x23
    b.eq    .Lrm_next
    /* Matched path and method! */
    ldp     x13, x14, [x27, #ROUTE_MW_FLAGS] /* mw_flags, handler_id */
    ldr     x15, [sp, #96]              /* nparams */
    mov     x4, x21
    mov     x5, x25
    mov     x6, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     xzr, x5, [x4, #RMATCH_STATUS]
    stp     x14, x13, [x4, #RMATCH_HANDLER_ID]
    stp     x6, x15, [x4, #RMATCH_ALLOW_MASK]
    mov     x0, #ROUTER_RES_MATCH
    ret
.Lrm_next:
    add     x25, x25, #1
    b       .Lrm_loop
.Lrm_nomatch:
    mov     x4, x21
    mov     x6, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #ROUTER_RES_404
    mov     x1, #ROUTER_RES_405
    cmp     x6, #0
    csel    x0, x1, x0, ne
    stp     x0, xzr, [x4, #RMATCH_STATUS]
    stp     xzr, xzr, [x4, #RMATCH_HANDLER_ID]
    stp     x6, xzr, [x4, #RMATCH_ALLOW_MASK]
    ret
.Lrm_404_fast:
    mov     x0, #ROUTER_RES_404
    stp     x0, xzr, [x4, #RMATCH_STATUS]
    stp     xzr, xzr, [x4, #RMATCH_HANDLER_ID]
    stp     xzr, xzr, [x4, #RMATCH_ALLOW_MASK]
    ret
FN_END mako_rtr_match

/* 12. i64 mako_rtr_append_tok(u8 *dst, u64 cap, u64 pos, const u8 *tok, u64 tlen, u64 cond)
 *     -> new_pos or MAKO_ERR_BOUNDS. If cond==0 returns pos; if pos>7 prepends ", ". */
FN_BEGIN mako_rtr_append_tok
    cbz     x5, .Lrat_skip
    mov     x6, #0
    mov     x7, #2
    cmp     x2, #7
    csel    x6, x7, x6, hi              /* extra = (pos > 7) ? 2 : 0 */
    sub     x8, x1, x2                  /* rem = cap - pos */
    add     x9, x4, x6                  /* need = tlen + extra */
    cmp     x9, x8
    b.hi    .Lrat_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* pos */
    mov     x20, x4                     /* tlen */
    cbz     x6, .Lrat_copy
    mov     w10, #','
    mov     w11, #' '
    add     x12, x0, x19
    strb    w10, [x12, #0]
    strb    w11, [x12, #1]
    add     x19, x19, #2
.Lrat_copy:
    add     x0, x0, x19
    mov     x1, x3                      /* tok */
    mov     x2, x20                     /* tlen */
    bl      SYM(mako_bufio_copy)
    add     x0, x19, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lrat_skip:
    mov     x0, x2
    ret
.Lrat_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rtr_append_tok

/* 13. i64 mako_rtr_write_allow(u64 allow_mask, u8 *dst, u64 cap)
 *     -> written len in [12..33], or ERR_INVALID / ERR_BOUNDS. Writes "Allow: ...\r\n". */
FN_BEGIN mako_rtr_write_allow
    and     x0, x0, #ROUTER_M_ALL
    cbz     x0, .Lrwa_inv
    cmp     x2, #12
    b.lo    .Lrwa_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* mask in 1..15 */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x0, x20
    ADR_PAGE(x1, .Lrtr_allow_pfx)
    ADD_PAGEOFF(x1, .Lrtr_allow_pfx)
    mov     x2, #7
    bl      SYM(mako_bufio_copy)
    mov     x22, #7                     /* pos */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, .Lrtr_m_get)
    ADD_PAGEOFF(x3, .Lrtr_m_get)
    mov     x4, #3
    and     x5, x19, #ROUTER_M_GET
    bl      SYM(mako_rtr_append_tok)
    cmp     x0, #0
    b.lt    .Lrwa_ep
    mov     x22, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, .Lrtr_m_post)
    ADD_PAGEOFF(x3, .Lrtr_m_post)
    mov     x4, #4
    and     x5, x19, #ROUTER_M_POST
    bl      SYM(mako_rtr_append_tok)
    cmp     x0, #0
    b.lt    .Lrwa_ep
    mov     x22, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, .Lrtr_m_opt)
    ADD_PAGEOFF(x3, .Lrtr_m_opt)
    mov     x4, #7
    and     x5, x19, #ROUTER_M_OPTIONS
    bl      SYM(mako_rtr_append_tok)
    cmp     x0, #0
    b.lt    .Lrwa_ep
    mov     x22, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, .Lrtr_m_head)
    ADD_PAGEOFF(x3, .Lrtr_m_head)
    mov     x4, #4
    and     x5, x19, #ROUTER_M_HEAD
    bl      SYM(mako_rtr_append_tok)
    cmp     x0, #0
    b.lt    .Lrwa_ep
    mov     x22, x0
    sub     x9, x21, x22
    cmp     x9, #2
    b.lo    .Lrwa_ep_oob
    mov     w10, #'\r'
    mov     w11, #'\n'
    add     x12, x20, x22
    strb    w10, [x12, #0]
    strb    w11, [x12, #1]
    add     x0, x22, #2
    b       .Lrwa_ep
.Lrwa_ep_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrwa_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lrwa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrwa_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rtr_write_allow

/* 14. i64 mako_rtr_write_404(u8 *dst, u64 cap) -> 118 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rtr_write_404
    cmp     x1, #118
    b.lo    .Lrw404_oob
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, .Lrtr_404_resp)
    ADD_PAGEOFF(x1, .Lrtr_404_resp)
    mov     x2, #118
    bl      SYM(mako_bufio_copy)
    mov     x0, #118
    ldp     x29, x30, [sp], #16
    ret
.Lrw404_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rtr_write_404

/* 15. i64 mako_rtr_write_405(u64 allow_mask, u8 *dst, u64 cap)
 *     -> written len in [148..169], or ERR_INVALID / ERR_BOUNDS. */
FN_BEGIN mako_rtr_write_405
    and     x0, x0, #ROUTER_M_ALL
    cbz     x0, .Lrw405_inv
    cmp     x2, #148                    /* 33 + 12 + 103 */
    b.lo    .Lrw405_oob
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* mask */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x0, x20
    ADR_PAGE(x1, .Lrtr_405_pfx)
    ADD_PAGEOFF(x1, .Lrtr_405_pfx)
    mov     x2, #33
    bl      SYM(mako_bufio_copy)
    mov     x0, x19
    add     x1, x20, #33
    sub     x2, x21, #33
    bl      SYM(mako_rtr_write_allow)
    cmp     x0, #0
    b.lt    .Lrw405_ep
    add     x22, x0, #33                /* pos after Allow:\r\n */
    sub     x9, x21, x22
    cmp     x9, #103
    b.lo    .Lrw405_ep_oob
    add     x0, x20, x22
    ADR_PAGE(x1, .Lrtr_405_sfx)
    ADD_PAGEOFF(x1, .Lrtr_405_sfx)
    mov     x2, #103
    bl      SYM(mako_bufio_copy)
    add     x0, x22, #103
    b       .Lrw405_ep
.Lrw405_ep_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrw405_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrw405_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrw405_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rtr_write_405

/* 16. u64 mako_rtr_mw_check(const MakoRouteMatch *m, u64 method,
 *                           const u8 *accept_enc, u64 ae_len, u64 *use_gzip_out)
 *     -> 204 if CORS OPTIONS preflight short-circuit, else 0 (proceed). Sets *use_gzip_out. */
FN_BEGIN mako_rtr_mw_check
    ldr     x9, [x0, #RMATCH_MW_FLAGS]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                     /* mw_flags */
    mov     x20, x1                     /* method */
    mov     x21, x4                     /* use_gzip_out */
    mov     x22, #0                     /* use_gzip */
    tst     x19, #ROUTER_MW_GZIP
    b.eq    .Lrmwc_cors
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_gzip_accepts_gzip)
    mov     x22, x0
.Lrmwc_cors:
    mov     x4, x21
    mov     x5, x22
    mov     x6, x19
    mov     x7, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x5, [x4]
    cmp     x7, #HTTP_METHOD_OPTIONS
    b.ne    .Lrmwc_go
    tst     x6, #ROUTER_MW_CORS
    b.eq    .Lrmwc_go
    mov     x0, #204
    ret
.Lrmwc_go:
    mov     x0, #0
    ret
FN_END mako_rtr_mw_check

SECTION_RODATA
.balign 8
.Lrtr_allow_pfx:
    .ascii  "Allow: "
.Lrtr_m_get:
    .ascii  "GET"
.Lrtr_m_post:
    .ascii  "POST"
.Lrtr_m_opt:
    .ascii  "OPTIONS"
.Lrtr_m_head:
    .ascii  "HEAD"
.Lrtr_404_resp:
    .ascii  "HTTP/1.1 404 Not Found\r\n"
    .ascii  "Content-Type: application/json\r\n"
    .ascii  "Content-Length: 21\r\n"
    .ascii  "Connection: close\r\n\r\n"
    .ascii  "{\"error\":\"not found\"}"
.Lrtr_405_pfx:
    .ascii  "HTTP/1.1 405 Method Not Allowed\r\n"
.Lrtr_405_sfx:
    .ascii  "Content-Type: application/json\r\n"
    .ascii  "Content-Length: 30\r\n"
    .ascii  "Connection: close\r\n\r\n"
    .ascii  "{\"error\":\"method not allowed\"}"
