/* Tests for src/utilities/http/router.S:
 * Exact, segment-safe prefix, and :param route matching, query-string stripping,
 * method bitmask & 405 Allow: generation across multi-route paths, 404/405 wire
 * formatting, CORS/GZIP middleware glue, and 64-iter PRNG param extraction fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "http_defs.inc"

.text

.Lrtrt_memeq:
    mov     x3, #0
.Lrtrt_ml:
    cmp     x3, x2
    b.hs    .Lrtrt_mok
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lrtrt_mno
    add     x3, x3, #1
    b       .Lrtrt_ml
.Lrtrt_mok:
    mov     x0, #0
    ret
.Lrtrt_mno:
    mov     x0, #1
    ret

FN_BEGIN mako_test_http_router
    sub     sp, sp, #2176
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack map:
     * [64..1615]   MakoHttpRouter (1552B)
     * [1616..1663] MakoRouteEntry scratch (48B)
     * [1664..1775] MakoRouteMatch (112B)
     * [1776..2031] Wire response buf (256B)
     * [2032..2063] MakoPrng (32B)
     * [2064..2127] Fuzz path buf (64B)
     * [2128..2143] use_gzip scalar (16B) */

    add     x0, sp, #64
    bl      SYM(mako_rtr_init)

    /* Route 0: POST / (EXACT, CORS|GZIP, handler=100) — JSON-RPC */
    add     x15, sp, #1616
    ADR_PAGE(x9, .Lrtrt_p_root)
    ADD_PAGEOFF(x9, .Lrtrt_p_root)
    mov     x10, #1
    stp     x9, x10, [x15, #ROUTE_PAT_PTR]
    mov     x11, #ROUTER_M_POST
    mov     x12, #ROUTER_MODE_EXACT
    stp     x11, x12, [x15, #ROUTE_METHODS]
    mov     x13, #(ROUTER_MW_CORS | ROUTER_MW_GZIP)
    mov     x14, #100
    stp     x13, x14, [x15, #ROUTE_MW_FLAGS]
    add     x0, sp, #64
    mov     x1, x15
    bl      SYM(mako_rtr_add)
    cbnz    x0, .Lrtrt_fail

    /* Route 1: GET|HEAD /healthz (EXACT, NONE, handler=101) */
    add     x15, sp, #1616
    ADR_PAGE(x9, .Lrtrt_p_hz)
    ADD_PAGEOFF(x9, .Lrtrt_p_hz)
    mov     x10, #8
    stp     x9, x10, [x15, #ROUTE_PAT_PTR]
    mov     x11, #(ROUTER_M_GET | ROUTER_M_HEAD)
    mov     x12, #ROUTER_MODE_EXACT
    stp     x11, x12, [x15, #ROUTE_METHODS]
    mov     x13, #ROUTER_MW_NONE
    mov     x14, #101
    stp     x13, x14, [x15, #ROUTE_MW_FLAGS]
    add     x0, sp, #64
    mov     x1, x15
    bl      SYM(mako_rtr_add)
    cbnz    x0, .Lrtrt_fail

    /* Route 2: GET /api (PREFIX, AUTH_KEY|GZIP, handler=102) */
    add     x15, sp, #1616
    ADR_PAGE(x9, .Lrtrt_p_api)
    ADD_PAGEOFF(x9, .Lrtrt_p_api)
    mov     x10, #4
    stp     x9, x10, [x15, #ROUTE_PAT_PTR]
    mov     x11, #ROUTER_M_GET
    mov     x12, #ROUTER_MODE_PREFIX
    stp     x11, x12, [x15, #ROUTE_METHODS]
    mov     x13, #(ROUTER_MW_AUTH_KEY | ROUTER_MW_GZIP)
    mov     x14, #102
    stp     x13, x14, [x15, #ROUTE_MW_FLAGS]
    add     x0, sp, #64
    mov     x1, x15
    bl      SYM(mako_rtr_add)
    cbnz    x0, .Lrtrt_fail

    /* Route 3: GET /blocks/:id/txs/:idx (PARAM, CORS|GZIP, handler=103) */
    add     x15, sp, #1616
    ADR_PAGE(x9, .Lrtrt_p_blk)
    ADD_PAGEOFF(x9, .Lrtrt_p_blk)
    mov     x10, #20
    stp     x9, x10, [x15, #ROUTE_PAT_PTR]
    mov     x11, #(ROUTER_M_GET | ROUTER_M_OPTIONS)
    mov     x12, #ROUTER_MODE_PARAM
    stp     x11, x12, [x15, #ROUTE_METHODS]
    mov     x13, #(ROUTER_MW_CORS | ROUTER_MW_GZIP)
    mov     x14, #103
    stp     x13, x14, [x15, #ROUTE_MW_FLAGS]
    add     x0, sp, #64
    mov     x1, x15
    bl      SYM(mako_rtr_add)
    cbnz    x0, .Lrtrt_fail

    /* 1. Exact match with query string stripped: GET /healthz?v=1 -> handler 101. */
    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_GET
    ADR_PAGE(x2, .Lrtrt_q_hz)
    ADD_PAGEOFF(x2, .Lrtrt_q_hz)
    mov     x3, #12
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cbnz    x0, .Lrtrt_fail
    ldr     x9, [sp, #(1664 + RMATCH_HANDLER_ID)]
    cmp     x9, #101
    b.ne    .Lrtrt_fail

    /* 2. 405 Method Not Allowed on POST /healthz -> allow_mask = GET|HEAD (9). */
    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_POST
    ADR_PAGE(x2, .Lrtrt_p_hz)
    ADD_PAGEOFF(x2, .Lrtrt_p_hz)
    mov     x3, #8
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cmp     x0, #ROUTER_RES_405
    b.ne    .Lrtrt_fail
    ldr     x9, [sp, #(1664 + RMATCH_ALLOW_MASK)]
    cmp     x9, #(ROUTER_M_GET | ROUTER_M_HEAD)
    b.ne    .Lrtrt_fail

    /* 3. Segment-safe prefix match: /api/v1 matches 102, /apiv2 returns 404! */
    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_GET
    ADR_PAGE(x2, .Lrtrt_q_apiv1)
    ADD_PAGEOFF(x2, .Lrtrt_q_apiv1)
    mov     x3, #7
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cbnz    x0, .Lrtrt_fail
    ldr     x9, [sp, #(1664 + RMATCH_HANDLER_ID)]
    cmp     x9, #102
    b.ne    .Lrtrt_fail

    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_GET
    ADR_PAGE(x2, .Lrtrt_q_apiv2)
    ADD_PAGEOFF(x2, .Lrtrt_q_apiv2)
    mov     x3, #6
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cmp     x0, #ROUTER_RES_404
    b.ne    .Lrtrt_fail

    /* 4. Param extraction: GET /blocks/42/txs/7 -> handler 103, params=["42", "7"]. */
    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_GET
    ADR_PAGE(x2, .Lrtrt_q_blk)
    ADD_PAGEOFF(x2, .Lrtrt_q_blk)
    mov     x3, #16
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cbnz    x0, .Lrtrt_fail
    ldr     x9, [sp, #(1664 + RMATCH_NUM_PARAMS)]
    cmp     x9, #2
    b.ne    .Lrtrt_fail
    ldr     x0, [sp, #(1664 + RMATCH_PARAMS + 0)]
    ldr     x1, [sp, #(1664 + RMATCH_PARAMS + 8)]
    cmp     x1, #2
    b.ne    .Lrtrt_fail
    ldrb    w10, [x0, #0]
    cmp     w10, #'4'
    b.ne    .Lrtrt_fail
    ldr     x0, [sp, #(1664 + RMATCH_PARAMS + 16)]
    ldr     x1, [sp, #(1664 + RMATCH_PARAMS + 24)]
    cmp     x1, #1
    b.ne    .Lrtrt_fail
    ldrb    w10, [x0, #0]
    cmp     w10, #'7'
    b.ne    .Lrtrt_fail

    /* 5. Middleware glue: OPTIONS + CORS -> 204; Accept-Encoding: gzip -> use_gzip=1. */
    add     x0, sp, #1664
    mov     x1, #HTTP_METHOD_OPTIONS
    ADR_PAGE(x2, .Lrtrt_ae_gz)
    ADD_PAGEOFF(x2, .Lrtrt_ae_gz)
    mov     x3, #10
    add     x4, sp, #2128
    bl      SYM(mako_rtr_mw_check)
    cmp     x0, #204
    b.ne    .Lrtrt_fail
    ldr     x9, [sp, #2128]
    cmp     x9, #1
    b.ne    .Lrtrt_fail

    /* 6. 404 (118B) & 405 (Allow: GET, POST -> 33+18+103 = 154B) wire responses. */
    add     x0, sp, #1776
    mov     x1, #256
    bl      SYM(mako_rtr_write_404)
    cmp     x0, #118
    b.ne    .Lrtrt_fail
    mov     x0, #(ROUTER_M_GET | ROUTER_M_POST)
    add     x1, sp, #1776
    mov     x2, #256
    bl      SYM(mako_rtr_write_405)
    cmp     x0, #154
    b.ne    .Lrtrt_fail
    add     x0, sp, #(1776 + 33)
    ADR_PAGE(x1, .Lrtrt_allow_gp)
    ADD_PAGEOFF(x1, .Lrtrt_allow_gp)
    mov     x2, #18
    bl      .Lrtrt_memeq
    cbnz    x0, .Lrtrt_fail

    /* 7. 64-iter PRNG fuzz: random decimal block/tx IDs -> /blocks/<id>/txs/<idx>. */
    add     x0, sp, #2032
    movz    x1, #0x4050
    movk    x1, #0x2026, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lrtrt_fuzz:
    cmp     x19, #64
    b.hs    .Lrtrt_pass
    add     x0, sp, #2064
    ADR_PAGE(x1, .Lrtrt_f_pfx)
    ADD_PAGEOFF(x1, .Lrtrt_f_pfx)
    mov     x2, #8                      /* "/blocks/" */
    bl      SYM(mako_bufio_copy)
    add     x0, sp, #2032
    bl      SYM(mako_prng_next)
    and     x20, x0, #0xffff            /* random block num */
    mov     x0, x20
    add     x1, sp, #(2064 + 8)
    bl      SYM(mako_u64_to_dec)
    add     x21, x0, #8                 /* pos after id */
    add     x0, sp, #2064
    add     x0, x0, x21
    ADR_PAGE(x1, .Lrtrt_f_mid)
    ADD_PAGEOFF(x1, .Lrtrt_f_mid)
    mov     x2, #5                      /* "/txs/" */
    bl      SYM(mako_bufio_copy)
    add     x21, x21, #5
    add     x0, sp, #2032
    bl      SYM(mako_prng_next)
    and     x22, x0, #0xff
    mov     x0, x22
    add     x1, sp, #2064
    add     x1, x1, x21
    bl      SYM(mako_u64_to_dec)
    add     x21, x21, x0                /* total path len */
    add     x0, sp, #64
    mov     x1, #HTTP_METHOD_GET
    add     x2, sp, #2064
    mov     x3, x21
    add     x4, sp, #1664
    bl      SYM(mako_rtr_match)
    cbnz    x0, .Lrtrt_fail
    ldr     x9, [sp, #(1664 + RMATCH_NUM_PARAMS)]
    cmp     x9, #2
    b.ne    .Lrtrt_fail
    add     x19, x19, #1
    b       .Lrtrt_fuzz

.Lrtrt_pass:
    mov     x0, #0
    b       .Lrtrt_ep
.Lrtrt_fail:
    mov     x0, #1
.Lrtrt_ep:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2176
    ret
FN_END mako_test_http_router

SECTION_RODATA
.balign 8
.Lrtrt_p_root:
    .ascii  "/"
.Lrtrt_p_hz:
    .ascii  "/healthz"
.Lrtrt_q_hz:
    .ascii  "/healthz?v=1"
.Lrtrt_p_api:
    .ascii  "/api"
.Lrtrt_q_apiv1:
    .ascii  "/api/v1"
.Lrtrt_q_apiv2:
    .ascii  "/apiv2"
.Lrtrt_p_blk:
    .ascii  "/blocks/:id/txs/:idx"
.Lrtrt_q_blk:
    .ascii  "/blocks/42/txs/7"
.Lrtrt_ae_gz:
    .ascii  "br, gzip  "
.Lrtrt_allow_gp:
    .ascii  "Allow: GET, POST\r\n"
.Lrtrt_f_pfx:
    .ascii  "/blocks/"
.Lrtrt_f_mid:
    .ascii  "/txs/"
